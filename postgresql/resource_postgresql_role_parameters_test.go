package postgresql

import (
	"database/sql"
	"fmt"
	"reflect"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/lib/pq"
)

func TestRoleParameterQueries(t *testing.T) {
	cases := []struct {
		name     string
		role     string
		old      map[string]any
		new      map[string]any
		expected []string
	}{
		{
			name: "new parameters are set in name order",
			role: "jane",
			new:  map[string]any{"work_mem": "64MB", "pgaudit.log": "write,ddl,role"},
			expected: []string{
				`ALTER ROLE "jane" SET pgaudit.log TO 'write,ddl,role'`,
				`ALTER ROLE "jane" SET work_mem TO '64MB'`,
			},
		},
		{
			name:     "only a changed value is set again",
			role:     "jane",
			old:      map[string]any{"work_mem": "64MB", "pgaudit.log": "write,ddl,role"},
			new:      map[string]any{"work_mem": "32MB", "pgaudit.log": "write,ddl,role"},
			expected: []string{`ALTER ROLE "jane" SET work_mem TO '32MB'`},
		},
		{
			name: "a parameter no longer listed is reset before the rest is set",
			role: "jane",
			old:  map[string]any{"work_mem": "64MB"},
			new:  map[string]any{"pgaudit.log": "write"},
			expected: []string{
				`ALTER ROLE "jane" RESET work_mem`,
				`ALTER ROLE "jane" SET pgaudit.log TO 'write'`,
			},
		},
		{
			name:     "a name that only changes case is not reset",
			role:     "jane",
			old:      map[string]any{"Work_Mem": "64MB"},
			new:      map[string]any{"work_mem": "64MB"},
			expected: []string{`ALTER ROLE "jane" SET work_mem TO '64MB'`},
		},
		{
			name:     "a role name is quoted as an identifier, a value as a literal",
			role:     `john.o"doe`,
			new:      map[string]any{"application_name": "it's"},
			expected: []string{`ALTER ROLE "john.o""doe" SET application_name TO 'it''s'`},
		},
		{
			name: "nothing to do",
			role: "jane",
			old:  map[string]any{"work_mem": "64MB"},
			new:  map[string]any{"work_mem": "64MB"},
		},
	}

	for _, c := range cases {
		if out := roleParameterQueries(c.role, c.old, c.new); !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("%s: got %#v, expected %#v", c.name, out, c.expected)
		}
	}
}

func TestValidateRoleParameters(t *testing.T) {
	cases := []struct {
		params map[string]any
		valid  bool
	}{
		{map[string]any{"pgaudit.log": "write", "log_statement": "mod", "work_mem": "64MB"}, true},
		{map[string]any{}, true},
		{map[string]any{"": "x"}, false},
		{map[string]any{"pgaudit.log; DROP ROLE jane": "x"}, false},
		{map[string]any{"pgaudit.log TO 'none' --": "x"}, false},
		{map[string]any{`"pgaudit.log"`: "x"}, false},
		{map[string]any{".log": "x"}, false},
		// Each of these has its own attribute.
		{map[string]any{"statement_timeout": "30000"}, false},
		{map[string]any{"Statement_Timeout": "30000"}, false},
		{map[string]any{"idle_in_transaction_session_timeout": "1"}, false},
		{map[string]any{"search_path": "public"}, false},
		{map[string]any{"role": "admin"}, false},
		// One parameter under two spellings.
		{map[string]any{"work_mem": "64MB", "Work_Mem": "32MB"}, false},
	}

	for _, c := range cases {
		_, errs := validateRoleParameters(c.params, "parameters")
		if valid := len(errs) == 0; valid != c.valid {
			t.Fatalf("parameters %v: expected valid=%t, got errors %v", c.params, c.valid, errs)
		}
	}
}

func TestReadRoleParameters(t *testing.T) {
	roleConfig := pq.ByteaArray{
		[]byte("statement_timeout=30000"),
		[]byte("work_mem=64MB"),
		[]byte("pgaudit.log=write,ddl,role"),
		[]byte("application_name=a=b"),
	}

	cases := []struct {
		name     string
		tracked  map[string]any
		expected map[string]any
	}{
		{
			name:     "nothing tracked, nothing reported",
			tracked:  map[string]any{},
			expected: map[string]any{},
		},
		{
			name:     "a tracked parameter reports the stored value, not the tracked one",
			tracked:  map[string]any{"pgaudit.log": "none"},
			expected: map[string]any{"pgaudit.log": "write,ddl,role"},
		},
		{
			name:     "a tracked parameter the role no longer has is dropped",
			tracked:  map[string]any{"log_statement": "mod", "work_mem": "64MB"},
			expected: map[string]any{"work_mem": "64MB"},
		},
		{
			name:     "the name keeps the spelling it was declared with",
			tracked:  map[string]any{"Work_Mem": "64MB"},
			expected: map[string]any{"Work_Mem": "64MB"},
		},
		{
			name:     "a value may contain an equals sign",
			tracked:  map[string]any{"application_name": ""},
			expected: map[string]any{"application_name": "a=b"},
		},
	}

	for _, c := range cases {
		if out := readRoleParameters(roleConfig, c.tracked); !reflect.DeepEqual(out, c.expected) {
			t.Fatalf("%s: got %#v, expected %#v", c.name, out, c.expected)
		}
	}
}

// work_mem and maintenance_work_mem are settable without superuser, so this also
// runs in the RDS-like suite.
func TestAccPostgresqlRole_Parameters(t *testing.T) {
	skipIfNotAcc(t)

	config := getTestConfig(t)
	dsn := config.connStr("postgres")

	const roleName = "tf_tests_role_parameters"
	const resourceName = "postgresql_role.with_parameters"

	roleConfig := func(parameters string) string {
		return fmt.Sprintf(`
	resource postgresql_role "with_parameters" {
		name              = "%s"
		statement_timeout = 30000
		%s
	}
	`, roleName, parameters)
	}

	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testAccPreCheck(t) },
		Providers:    testAccProviders,
		CheckDestroy: testAccCheckPostgresqlRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: roleConfig(`parameters = { work_mem = "64MB" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "parameters.%", "1"),
					resource.TestCheckResourceAttr(resourceName, "parameters.work_mem", "64MB"),
					resource.TestCheckResourceAttr(resourceName, "statement_timeout", "30000"),
					checkRoleParameter(t, dsn, roleName, "work_mem", strPtr("64MB")),
					checkRoleParameter(t, dsn, roleName, "statement_timeout", strPtr("30000")),
				),
			},
			{
				// A value change is an in-place update.
				Config: roleConfig(`parameters = { work_mem = "32MB" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "parameters.work_mem", "32MB"),
					checkRoleParameter(t, dsn, roleName, "work_mem", strPtr("32MB")),
				),
			},
			{
				// A value changed by hand is drift, and the next apply puts it back.
				PreConfig: func() {
					dbExecute(t, dsn, fmt.Sprintf("ALTER ROLE %s SET work_mem TO '8MB'", roleName))
				},
				Config: roleConfig(`parameters = { work_mem = "32MB" }`),
				Check:  checkRoleParameter(t, dsn, roleName, "work_mem", strPtr("32MB")),
			},
			{
				// So is a setting removed by hand.
				PreConfig: func() {
					dbExecute(t, dsn, fmt.Sprintf("ALTER ROLE %s RESET work_mem", roleName))
				},
				Config: roleConfig(`parameters = { work_mem = "32MB" }`),
				Check:  checkRoleParameter(t, dsn, roleName, "work_mem", strPtr("32MB")),
			},
			{
				// A setting made by hand that the configuration never names is not drift.
				PreConfig: func() {
					dbExecute(t, dsn, fmt.Sprintf("ALTER ROLE %s SET maintenance_work_mem TO '128MB'", roleName))
				},
				Config:   roleConfig(`parameters = { work_mem = "32MB" }`),
				PlanOnly: true,
			},
			{
				// A second parameter is added without touching the first.
				Config: roleConfig(`parameters = { work_mem = "32MB", temp_buffers = "16MB" }`),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "parameters.%", "2"),
					checkRoleParameter(t, dsn, roleName, "work_mem", strPtr("32MB")),
					checkRoleParameter(t, dsn, roleName, "temp_buffers", strPtr("16MB")),
				),
			},
			{
				// Dropping the attribute resets what it listed and nothing else.
				Config: roleConfig(""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "parameters.%", "0"),
					checkRoleParameter(t, dsn, roleName, "work_mem", nil),
					checkRoleParameter(t, dsn, roleName, "temp_buffers", nil),
					checkRoleParameter(t, dsn, roleName, "maintenance_work_mem", strPtr("128MB")),
					checkRoleParameter(t, dsn, roleName, "statement_timeout", strPtr("30000")),
				),
			},
		},
	})
}

// A custom-prefixed parameter (pgaudit.log), which only a superuser may set.
func TestAccPostgresqlRole_ParametersCustomPrefix(t *testing.T) {
	skipIfNotAcc(t)
	skipIfNotSuperuser(t)

	config := getTestConfig(t)
	dsn := config.connStr("postgres")

	const roleName = "tf_tests_role_parameters_custom"

	roleConfig := fmt.Sprintf(`
	resource postgresql_role "audited" {
		name  = "%s"
		login = true
		parameters = {
			"pgaudit.log" = "write,ddl,role"
		}
	}
	`, roleName)

	resource.Test(t, resource.TestCase{
		PreCheck:     func() { testAccPreCheck(t) },
		Providers:    testAccProviders,
		CheckDestroy: testAccCheckPostgresqlRoleDestroy,
		Steps: []resource.TestStep{
			{
				Config: roleConfig,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("postgresql_role.audited", "parameters.pgaudit.log", "write,ddl,role"),
					checkRoleParameter(t, dsn, roleName, "pgaudit.log", strPtr("write,ddl,role")),
				),
			},
			{
				Config:   roleConfig,
				PlanOnly: true,
			},
		},
	})
}

func TestAccPostgresqlRole_ParametersWithOwnAttribute(t *testing.T) {
	skipIfNotAcc(t)

	resource.Test(t, resource.TestCase{
		PreCheck:  func() { testAccPreCheck(t) },
		Providers: testAccProviders,
		Steps: []resource.TestStep{
			{
				Config: `
	resource postgresql_role "refused" {
		name = "tf_tests_role_parameters_refused"
		parameters = {
			statement_timeout = "30000"
		}
	}
	`,
				ExpectError: regexp.MustCompile("statement_timeout is set with the statement_timeout attribute"),
			},
		},
	})
}

func strPtr(s string) *string { return &s }

// checkRoleParameter checks the role's stored setting: expected nil means the
// parameter must not be set for the role.
func checkRoleParameter(t *testing.T, dsn, role, parameter string, expected *string) resource.TestCheckFunc {
	const query = `
SELECT substr(cfg, strpos(cfg, '=') + 1)
FROM pg_roles r, unnest(r.rolconfig) AS cfg
WHERE r.rolname = $1 AND lower(split_part(cfg, '=', 1)) = lower($2)`

	return func(s *terraform.State) error {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatalf("could to create connection pool: %v", err)
		}
		defer closeDB(t, db)

		var value string
		err = db.QueryRow(query, role, parameter).Scan(&value)

		switch {
		case err == sql.ErrNoRows:
			if expected != nil {
				return fmt.Errorf("Role %s has no %s setting, expected %q", role, parameter, *expected)
			}
			return nil
		case err != nil:
			t.Fatalf("could not check role parameter: %v", err)
		}

		if expected == nil {
			return fmt.Errorf("Role %s still has %s=%s", role, parameter, value)
		}
		if value != *expected {
			return fmt.Errorf("Role %s has %s=%s, expected %q", role, parameter, value, *expected)
		}
		return nil
	}
}
