package postgresql

import (
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/lib/pq"
)

// The parameters attribute of postgresql_role is a videahealth fork addition
// (not upstream).
//
// It sets entries of the role's default configuration (ALTER ROLE ... SET) for
// any parameter that has no attribute of its own, such as pgaudit.log. Only the
// parameters listed are managed: a setting made outside Terraform that the
// configuration never names is neither shown as drift nor reset.

const roleParametersAttr = "parameters"

// A parameter name cannot be sent as a bind value or quoted as one identifier
// (pgaudit.log is two), so only plain dotted names are accepted.
var roleParameterNameRegexp = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$`)

// Settings that already have an attribute. Listing one in parameters as well
// would have the two overwrite each other.
var roleParametersWithOwnAttr = map[string]string{
	"search_path":                         roleSearchPathAttr,
	"statement_timeout":                   roleStatementTimeoutAttr,
	"idle_in_transaction_session_timeout": roleIdleInTransactionSessionTimeoutAttr,
	"role":                                roleAssumeRoleAttr,
}

func validateRoleParameters(v any, k string) ([]string, []error) {
	params, _ := v.(map[string]any)

	var errs []error
	seen := make(map[string]string, len(params))
	for _, name := range sortedRoleParameterNames(params) {
		lower := strings.ToLower(name)

		if !roleParameterNameRegexp.MatchString(name) {
			errs = append(errs, fmt.Errorf("%q: %q is not a valid configuration parameter name", k, name))
			continue
		}
		if attr, ok := roleParametersWithOwnAttr[lower]; ok {
			errs = append(errs, fmt.Errorf("%q: %s is set with the %s attribute, not in %s", k, name, attr, k))
			continue
		}
		// Postgres compares parameter names without case.
		if other, ok := seen[lower]; ok {
			errs = append(errs, fmt.Errorf("%q: %s and %s are the same parameter", k, other, name))
			continue
		}
		seen[lower] = name
	}

	return nil, errs
}

// readRoleParameters returns the role's current value for each tracked
// parameter, leaving out the ones the role no longer has. Postgres stores a
// known parameter under its canonical name, so names are matched without case.
func readRoleParameters(roleConfig pq.ByteaArray, tracked map[string]any) map[string]any {
	current := make(map[string]string, len(roleConfig))
	for _, entry := range roleConfig {
		if name, value, ok := strings.Cut(string(entry), "="); ok {
			current[strings.ToLower(name)] = value
		}
	}

	params := make(map[string]any, len(tracked))
	for name := range tracked {
		if value, ok := current[strings.ToLower(name)]; ok {
			params[name] = value
		}
	}
	return params
}

func setRoleParameters(txn *sql.Tx, d *schema.ResourceData) error {
	if !d.HasChange(roleParametersAttr) {
		return nil
	}

	roleName := d.Get(roleNameAttr).(string)
	o, n := d.GetChange(roleParametersAttr)

	for _, query := range roleParameterQueries(roleName, o.(map[string]any), n.(map[string]any)) {
		if _, err := txn.Exec(query); err != nil {
			return fmt.Errorf("could not set parameters for %s (%s): %w", roleName, query, err)
		}
	}
	return nil
}

// roleParameterQueries returns the statements that take a role from oldParams to
// newParams: a RESET for each parameter no longer listed, then a SET for each
// one that is new or has another value.
func roleParameterQueries(roleName string, oldParams, newParams map[string]any) []string {
	role := pq.QuoteIdentifier(roleName)

	kept := make(map[string]bool, len(newParams))
	for name := range newParams {
		kept[strings.ToLower(name)] = true
	}

	var queries []string
	for _, name := range sortedRoleParameterNames(oldParams) {
		if !kept[strings.ToLower(name)] {
			queries = append(queries, fmt.Sprintf("ALTER ROLE %s RESET %s", role, name))
		}
	}
	for _, name := range sortedRoleParameterNames(newParams) {
		value, _ := newParams[name].(string)
		if oldValue, ok := oldParams[name].(string); ok && oldValue == value {
			continue
		}
		queries = append(queries, fmt.Sprintf("ALTER ROLE %s SET %s TO %s", role, name, pq.QuoteLiteral(value)))
	}
	return queries
}

func sortedRoleParameterNames(params map[string]any) []string {
	names := make([]string, 0, len(params))
	for name := range params {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
