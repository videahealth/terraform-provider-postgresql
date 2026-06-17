package postgresql

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/lib/pq"
)

const (
	// This returns the role membership for role, grant_role
	getGrantRoleQuery = `
SELECT
  pg_get_userbyid(member) as role,
  pg_get_userbyid(roleid) as grant_role,
  admin_option
FROM
  pg_auth_members
WHERE
  pg_get_userbyid(member) = $1 AND
  pg_get_userbyid(roleid) = $2;
`
)

func resourcePostgreSQLGrantRole() *schema.Resource {
	return &schema.Resource{
		Create: PGResourceFunc(resourcePostgreSQLGrantRoleCreate),
		// with_admin_option is an in-place-updatable attribute (admin option can
		// be toggled with GRANT ... WITH ADMIN OPTION / REVOKE ADMIN OPTION FOR
		// without dropping the membership), so the Update func is reused for it.
		// Create revokes-then-grants in one transaction, so it is idempotent and
		// safe to reuse here — same pattern as postgresql_default_privileges.
		//
		// The Update func is also what lets a planned_sql-only diff (the one-time
		// backfill when an existing resource gains the Computed attribute on a
		// provider upgrade) apply in place: planned_sql is Computed and NOT
		// ForceNew, and without an Update func Terraform core rejects that diff
		// with "doesn't support update". Note the SDK's InternalValidate requires
		// at least one genuinely updatable (non-ForceNew, non-Computed) field for
		// the Update func to be allowed at all — with_admin_option provides it;
		// role and grant_role remain ForceNew so renaming either forces replace.
		Update: PGResourceFunc(resourcePostgreSQLGrantRoleCreate),
		Read:   PGResourceFunc(resourcePostgreSQLGrantRoleRead),
		Delete: PGResourceFunc(resourcePostgreSQLGrantRoleDelete),

		CustomizeDiff: resourcePostgreSQLGrantRolePlannedSQL,

		Schema: map[string]*schema.Schema{
			"role": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The name of the role to grant grant_role",
			},
			"grant_role": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The name of the role that is granted to role",
			},
			"with_admin_option": {
				Type:     schema.TypeBool,
				Optional: true,
				Default:  false,
				// Not ForceNew: admin option toggles in place via the revoke/grant
				// Update path, and it is also the updatable field that makes the
				// Update func valid under the SDK's InternalValidate (see above).
				Description: "Permit the grant recipient to grant it to others",
			},
			"planned_sql": plannedSQLSchema(),
		},
	}
}

// resourcePostgreSQLGrantRolePlannedSQL renders the revoke/grant statements the
// create/update path will run and stamps them onto planned_sql. role and
// grant_role are ForceNew, so changing either is a create/replace; changing
// with_admin_option is an in-place update. Either way the path revokes before
// granting, so the rendered SQL is correct for both. A diff that touches only
// planned_sql is handled by the Update func (see above).
func resourcePostgreSQLGrantRolePlannedSQL(_ context.Context, d *schema.ResourceDiff, _ interface{}) error {
	keys := []string{"role", "grant_role", "with_admin_option"}

	if d.Id() != "" {
		changed := false
		for _, k := range keys {
			if d.HasChange(k) {
				changed = true
				break
			}
		}
		if !changed {
			return nil
		}
	}

	if !allNewValuesKnown(d, keys...) {
		return d.SetNewComputed(plannedSQLKey)
	}

	return d.SetNew(plannedSQLKey, renderGrantRoleStatements(d.Get))
}

// renderGrantRoleStatements builds the REVOKE/GRANT statements a
// postgresql_grant_role apply runs. Shared by CustomizeDiff (plan time) and
// Create (apply time) so planned_sql is identical in both and is persisted to
// state on apply.
func renderGrantRoleStatements(getter ResourceSchemeGetter) []string {
	return []string{
		createRevokeRoleQuery(getter),
		createGrantRoleQuery(getter),
	}
}

func resourcePostgreSQLGrantRoleRead(db *DBConnection, d *schema.ResourceData) error {
	if !db.featureSupported(featurePrivileges) {
		return fmt.Errorf(
			"postgresql_grant_role resource is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	return readGrantRole(db, d)
}

func resourcePostgreSQLGrantRoleCreate(db *DBConnection, d *schema.ResourceData) error {
	if !db.featureSupported(featurePrivileges) {
		return fmt.Errorf(
			"postgresql_grant_role resource is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	txn, err := startTransaction(db.client, "")
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	// Revoke the granted roles before granting them again.
	if err = revokeRole(txn, d); err != nil {
		return err
	}

	if err = grantRole(txn, d); err != nil {
		return err
	}

	if err = txn.Commit(); err != nil {
		return fmt.Errorf("could not commit transaction: %w", err)
	}

	d.SetId(generateGrantRoleID(d))

	// Persist the rendered SQL so the Computed planned_sql survives apply.
	if err := d.Set(plannedSQLKey, renderGrantRoleStatements(d.Get)); err != nil {
		return err
	}

	return readGrantRole(db, d)
}

func resourcePostgreSQLGrantRoleDelete(db *DBConnection, d *schema.ResourceData) error {
	if !db.featureSupported(featurePrivileges) {
		return fmt.Errorf(
			"postgresql_grant_role resource is not supported for this Postgres version (%s)",
			db.version,
		)
	}

	txn, err := startTransaction(db.client, "")
	if err != nil {
		return err
	}
	defer deferredRollback(txn)

	if err = revokeRole(txn, d); err != nil {
		return err
	}

	if err = txn.Commit(); err != nil {
		return fmt.Errorf("could not commit transaction: %w", err)
	}

	return nil
}

func readGrantRole(db QueryAble, d *schema.ResourceData) error {
	var roleName, grantRoleName string
	var withAdminOption bool

	grantRoleID := d.Id()

	values := []any{
		&roleName,
		&grantRoleName,
		&withAdminOption,
	}

	err := db.QueryRow(getGrantRoleQuery, d.Get("role"), d.Get("grant_role")).Scan(values...)
	switch {
	case err == sql.ErrNoRows:
		log.Printf("[WARN] PostgreSQL grant role (%q) not found", grantRoleID)
		d.SetId("")
		return nil
	case err != nil:
		return fmt.Errorf("error reading grant role: %w", err)
	}

	d.Set("role", roleName)
	d.Set("grant_role", grantRoleName)
	d.Set("with_admin_option", withAdminOption)

	d.SetId(generateGrantRoleID(d))

	return nil
}

func createGrantRoleQuery(getter ResourceSchemeGetter) string {
	grantRole, _ := getter("grant_role").(string)
	role, _ := getter("role").(string)

	query := fmt.Sprintf(
		"GRANT %s TO %s",
		pq.QuoteIdentifier(grantRole),
		pq.QuoteIdentifier(role),
	)
	if wao, _ := getter("with_admin_option").(bool); wao {
		query = query + " WITH ADMIN OPTION"
	}

	return query
}

func createRevokeRoleQuery(getter ResourceSchemeGetter) string {
	grantRole, _ := getter("grant_role").(string)
	role, _ := getter("role").(string)

	return fmt.Sprintf(
		"REVOKE %s FROM %s",
		pq.QuoteIdentifier(grantRole),
		pq.QuoteIdentifier(role),
	)
}

func grantRole(txn *sql.Tx, d *schema.ResourceData) error {
	query := createGrantRoleQuery(d.Get)
	if _, err := txn.Exec(query); err != nil {
		return fmt.Errorf("could not execute grant query: %w", err)
	}
	return nil
}

func revokeRole(txn *sql.Tx, d *schema.ResourceData) error {
	query := createRevokeRoleQuery(d.Get)
	if _, err := txn.Exec(query); err != nil {
		return fmt.Errorf("could not execute revoke query: %w", err)
	}
	return nil
}

func generateGrantRoleID(d *schema.ResourceData) string {
	return strings.Join([]string{d.Get("role").(string), d.Get("grant_role").(string), strconv.FormatBool(d.Get("with_admin_option").(bool))}, "_")
}
