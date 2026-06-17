package postgresql

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/validation"

	// Use Postgres as SQL driver
	"github.com/lib/pq"
)

func resourcePostgreSQLDefaultPrivileges() *schema.Resource {
	return &schema.Resource{
		Create: PGResourceFunc(resourcePostgreSQLDefaultPrivilegesCreate),
		Update: PGResourceFunc(resourcePostgreSQLDefaultPrivilegesCreate),
		Read:   PGResourceFunc(resourcePostgreSQLDefaultPrivilegesRead),
		Delete: PGResourceFunc(resourcePostgreSQLDefaultPrivilegesDelete),

		CustomizeDiff: resourcePostgreSQLDefaultPrivilegesPlannedSQL,

		Schema: map[string]*schema.Schema{
			"role": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The name of the role to which grant default privileges on",
			},
			"database": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The database to grant default privileges for this role",
			},
			"owner": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Target role for which to alter default privileges.",
			},
			"schema": {
				Type:        schema.TypeString,
				Optional:    true,
				ForceNew:    true,
				Description: "The database schema to set default privileges for this role",
			},
			"object_type": {
				Type:     schema.TypeString,
				Required: true,
				ForceNew: true,
				ValidateFunc: validation.StringInSlice([]string{
					"table",
					"sequence",
					"function",
					"routine",
					"type",
					"schema",
				}, false),
				Description: "The PostgreSQL object type to set the default privileges on (one of: table, sequence, function, routine, type, schema)",
			},
			"privileges": {
				Type:        schema.TypeSet,
				Required:    true,
				Elem:        &schema.Schema{Type: schema.TypeString},
				Set:         schema.HashString,
				Description: "The list of privileges to apply as default privileges",
			},
			"with_grant_option": {
				Type:        schema.TypeBool,
				Optional:    true,
				ForceNew:    true,
				Default:     false,
				Description: "Permit the grant recipient to grant it to others",
			},
			"planned_sql": plannedSQLSchema(),
		},
	}
}

// resourcePostgreSQLDefaultPrivilegesPlannedSQL renders the ALTER DEFAULT
// PRIVILEGES revoke/grant statements the create path will run and stamps them
// onto planned_sql. The create path always revokes all default privileges
// before granting, using the current values (it does not diff against the
// previous set), so we render with the new values here too.
func resourcePostgreSQLDefaultPrivilegesPlannedSQL(_ context.Context, d *schema.ResourceDiff, _ interface{}) error {
	keys := []string{"role", "database", "owner", "schema", "object_type", "privileges", "with_grant_option"}

	isCreate := d.Id() == ""
	isReplace := false
	for _, k := range keys {
		if k == "privileges" {
			continue
		}
		if d.HasChange(k) {
			isReplace = true
			break
		}
	}

	if !isCreate && !isReplace && !d.HasChange("privileges") {
		return nil
	}

	if !allNewValuesKnown(d, keys...) {
		return d.SetNewComputed(plannedSQLKey)
	}

	return d.SetNew(plannedSQLKey, renderDefaultPrivilegesStatements(d.Get))
}

// renderDefaultPrivilegesStatements builds the ALTER DEFAULT PRIVILEGES
// REVOKE/GRANT statements a postgresql_default_privileges apply runs. Shared by
// CustomizeDiff (plan time) and CreateOrUpdate (apply time) so planned_sql is
// identical in both and is persisted to state on apply.
func renderDefaultPrivilegesStatements(getter ResourceSchemeGetter) []string {
	privileges := []string{}
	for _, priv := range getter("privileges").(*schema.Set).List() {
		privileges = append(privileges, priv.(string))
	}

	statements := []string{createDefaultPrivilegesRevokeQuery(getter)}
	if len(privileges) > 0 {
		statements = append(statements, createDefaultPrivilegesGrantQuery(getter, privileges))
	}
	return statements
}

func resourcePostgreSQLDefaultPrivilegesRead(db *DBConnection, d *schema.ResourceData) error {
	pgSchema := d.Get("schema").(string)
	objectType := d.Get("object_type").(string)

	if pgSchema != "" && objectType == "schema" && !db.featureSupported(featurePrivilegesOnSchemas) {
		return fmt.Errorf(
			"changing default privileges for schemas is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	if objectType == "routine" && !db.featureSupported(featureRoutine) {
		return fmt.Errorf(
			"object type ROUTINE is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	exists, err := checkRoleDBSchemaExists(db, d)
	if err != nil {
		return err
	}
	if !exists {
		d.SetId("")
		return nil
	}

	txn, err := startTransaction(db.client, d.Get("database").(string))
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	return readRoleDefaultPrivileges(txn, d)
}

func resourcePostgreSQLDefaultPrivilegesCreate(db *DBConnection, d *schema.ResourceData) error {
	pgSchema := d.Get("schema").(string)
	objectType := d.Get("object_type").(string)

	if pgSchema != "" && objectType == "schema" {
		if !db.featureSupported(featurePrivilegesOnSchemas) {
			return fmt.Errorf(
				"changing default privileges for schemas is not supported for this Postgres version (%s)",
				db.version,
			)
		}
		return fmt.Errorf("cannot specify `schema` when `object_type` is `schema`")
	}

	if objectType == "routine" && !db.featureSupported(featureRoutine) {
		return fmt.Errorf(
			"object type ROUTINE is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	if d.Get("with_grant_option").(bool) && strings.ToLower(d.Get("role").(string)) == "public" {
		return fmt.Errorf("with_grant_option cannot be true for role 'public'")
	}

	if err := validatePrivileges(d); err != nil {
		return err
	}

	database := d.Get("database").(string)
	owner := d.Get("owner").(string)

	txn, err := startTransaction(db.client, database)
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	if err := pgLockRole(txn, owner); err != nil {
		return err
	}

	// Needed in order to set the owner of the db if the connection user is not a superuser
	if err := withRolesGranted(txn, []string{owner}, func() error {

		// Revoke all privileges before granting otherwise reducing privileges will not work.
		// We just have to revoke them in the same transaction so role will not lose its privileges
		// between revoke and grant.
		if err = revokeRoleDefaultPrivileges(txn, d); err != nil {
			return err
		}

		if err = grantRoleDefaultPrivileges(txn, d); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}

	if err := txn.Commit(); err != nil {
		return err
	}

	d.SetId(generateDefaultPrivilegesID(d))

	// Persist the rendered SQL so the Computed planned_sql survives apply.
	if err := d.Set(plannedSQLKey, renderDefaultPrivilegesStatements(d.Get)); err != nil {
		return err
	}

	txn, err = startTransaction(db.client, d.Get("database").(string))
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	return readRoleDefaultPrivileges(txn, d)
}

func resourcePostgreSQLDefaultPrivilegesDelete(db *DBConnection, d *schema.ResourceData) error {
	owner := d.Get("owner").(string)
	pgSchema := d.Get("schema").(string)
	objectType := d.Get("object_type").(string)

	if pgSchema != "" && objectType == "schema" && !db.featureSupported(featurePrivilegesOnSchemas) {
		return fmt.Errorf(
			"changing default privileges for schemas is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	txn, err := startTransaction(db.client, d.Get("database").(string))
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	if err := pgLockRole(txn, owner); err != nil {
		return err
	}

	// Needed in order to set the owner of the db if the connection user is not a superuser
	if err := withRolesGranted(txn, []string{owner}, func() error {
		return revokeRoleDefaultPrivileges(txn, d)
	}); err != nil {
		return err
	}

	if err := txn.Commit(); err != nil {
		return err
	}

	return nil
}

func readRoleDefaultPrivileges(txn *sql.Tx, d *schema.ResourceData) error {
	role := d.Get("role").(string)
	owner := d.Get("owner").(string)
	pgSchema := d.Get("schema").(string)
	objectType := d.Get("object_type").(string)
	privilegesInput := d.Get("privileges").(*schema.Set).List()

	if err := pgLockRole(txn, owner); err != nil {
		return err
	}

	roleOID, err := getRoleOID(txn, role)
	if err != nil {
		return err
	}

	var query string
	var queryArgs []any

	if pgSchema != "" {
		query = `SELECT array_agg(prtype) FROM (
		SELECT defaclnamespace, (aclexplode(defaclacl)).* FROM pg_default_acl
		WHERE defaclobjtype = $3
	) AS t (namespace, grantor_oid, grantee_oid, prtype, grantable)
	JOIN pg_namespace ON pg_namespace.oid = namespace
	WHERE grantee_oid = $1 AND nspname = $2 AND pg_get_userbyid(grantor_oid) = $4;
`
		queryArgs = []any{roleOID, pgSchema, objectTypes[objectType], owner}
	} else {
		query = `SELECT array_agg(prtype) FROM (
		SELECT defaclnamespace, (aclexplode(defaclacl)).* FROM pg_default_acl
		WHERE defaclobjtype = $2
	) AS t (namespace, grantor_oid, grantee_oid, prtype, grantable)
	WHERE grantee_oid = $1 AND namespace = 0 AND pg_get_userbyid(grantor_oid) = $3;
`
		queryArgs = []any{roleOID, objectTypes[objectType], owner}
	}

	// This query aggregates the list of default privileges type (prtype)
	// for the role (grantee), owner (grantor), schema (namespace name)
	// and the specified object type (defaclobjtype).

	var privileges pq.ByteaArray
	if err := txn.QueryRow(
		query, queryArgs...,
	).Scan(&privileges); err != nil {
		return fmt.Errorf("could not read default privileges: %w", err)
	}

	// We consider no privileges as "not exists" unless no privileges were provided as input
	if len(privileges) == 0 {
		log.Printf("[DEBUG] no default privileges for role %s in schema %s", role, pgSchema)
		if len(privilegesInput) != 0 {
			d.SetId("")
			return nil
		}
	}

	privilegesSet := pgArrayToSet(privileges)
	privilegesEqual := resourcePrivilegesEqual(privilegesSet, d)

	if !privilegesEqual {
		d.Set("privileges", privilegesSet)
	}
	d.SetId(generateDefaultPrivilegesID(d))

	return nil
}

// createDefaultPrivilegesGrantQuery builds the ALTER DEFAULT PRIVILEGES ... GRANT
// statement. Extracted from grantRoleDefaultPrivileges so it can also be rendered
// at plan time into planned_sql.
func createDefaultPrivilegesGrantQuery(getter ResourceSchemeGetter, privileges []string) string {
	var inSchema string
	if pgSchema := getter("schema").(string); pgSchema != "" {
		inSchema = fmt.Sprintf("IN SCHEMA %s", pq.QuoteIdentifier(pgSchema))
	}

	query := fmt.Sprintf("ALTER DEFAULT PRIVILEGES FOR ROLE %s %s GRANT %s ON %sS TO %s",
		pq.QuoteIdentifier(getter("owner").(string)),
		inSchema,
		strings.Join(privileges, ","),
		strings.ToUpper(getter("object_type").(string)),
		pq.QuoteIdentifier(getter("role").(string)),
	)

	if getter("with_grant_option").(bool) {
		query = query + " WITH GRANT OPTION"
	}

	return query
}

// createDefaultPrivilegesRevokeQuery builds the ALTER DEFAULT PRIVILEGES ... REVOKE
// statement. Extracted from revokeRoleDefaultPrivileges for plan-time rendering.
func createDefaultPrivilegesRevokeQuery(getter ResourceSchemeGetter) string {
	var inSchema string
	if pgSchema := getter("schema").(string); pgSchema != "" {
		inSchema = fmt.Sprintf("IN SCHEMA %s", pq.QuoteIdentifier(pgSchema))
	}

	return fmt.Sprintf(
		"ALTER DEFAULT PRIVILEGES FOR ROLE %s %s REVOKE ALL ON %sS FROM %s",
		pq.QuoteIdentifier(getter("owner").(string)),
		inSchema,
		strings.ToUpper(getter("object_type").(string)),
		pq.QuoteIdentifier(getter("role").(string)),
	)
}

func grantRoleDefaultPrivileges(txn *sql.Tx, d *schema.ResourceData) error {
	privileges := []string{}
	for _, priv := range d.Get("privileges").(*schema.Set).List() {
		privileges = append(privileges, priv.(string))
	}

	if len(privileges) == 0 {
		log.Printf("[DEBUG] no default privileges to grant for role %s, owner %s in database: %s,", d.Get("role").(string), d.Get("owner").(string), d.Get("database").(string))
		return nil
	}

	query := createDefaultPrivilegesGrantQuery(d.Get, privileges)

	if _, err := txn.Exec(query); err != nil {
		return fmt.Errorf("could not alter default privileges: %w", err)
	}

	return nil
}

func revokeRoleDefaultPrivileges(txn *sql.Tx, d *schema.ResourceData) error {
	query := createDefaultPrivilegesRevokeQuery(d.Get)

	if _, err := txn.Exec(query); err != nil {
		return fmt.Errorf("could not revoke default privileges: %w", err)
	}
	return nil
}

func generateDefaultPrivilegesID(d *schema.ResourceData) string {
	pgSchema := d.Get("schema").(string)
	if pgSchema == "" {
		pgSchema = "noschema"
	}

	return strings.Join([]string{
		d.Get("role").(string), d.Get("database").(string), pgSchema,
		d.Get("owner").(string), d.Get("object_type").(string),
	}, "_")

}
