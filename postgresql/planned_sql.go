package postgresql

import (
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// plannedSQL is a videahealth fork addition (not upstream).
//
// It surfaces, at plan time, the exact GRANT/REVOKE SQL a grant-ish resource
// will execute on apply. The statements are rendered by the provider's own
// query builders inside a CustomizeDiff, so what shows up in a `terraform plan`
// (and therefore in the Atlantis plan comment) is byte-for-byte what the
// Create/Update path runs — and it is captured in the planfile, preserving the
// plan==apply guarantee.

const plannedSQLKey = "planned_sql"

// plannedSQLSchema returns the read-only attribute definition shared by every
// resource that renders its SQL at plan time.
func plannedSQLSchema() *schema.Schema {
	return &schema.Schema{
		Type:        schema.TypeList,
		Computed:    true,
		Elem:        &schema.Schema{Type: schema.TypeString},
		Description: "The exact SQL statements this resource will execute on apply, rendered at plan time.",
	}
}

// allNewValuesKnown reports whether every listed attribute has a known (i.e.
// non-computed) new value in the diff. If any input is still unknown we cannot
// render the SQL yet and must mark planned_sql as computed instead.
func allNewValuesKnown(d *schema.ResourceDiff, keys ...string) bool {
	for _, k := range keys {
		if !d.NewValueKnown(k) {
			return false
		}
	}
	return true
}

// previousValueGetter returns a getter that yields the prior value for any
// changed attribute and the new value otherwise. This mirrors the revoke step
// of an in-place update, which revokes the previously-granted privileges before
// granting the new set.
//
// It accepts anything exposing Get/GetChange/HasChange so it can be used both
// from a CustomizeDiff (*schema.ResourceDiff, plan time) and from a
// Create/Update (*schema.ResourceData, apply time) — the apply path renders and
// persists planned_sql so it stays stable on subsequent plans.
func previousValueGetter(d changeAwareGetter) ResourceSchemeGetter {
	return func(name string) any {
		if d.HasChange(name) {
			old, _ := d.GetChange(name)
			return old
		}
		return d.Get(name)
	}
}

// changeAwareGetter is satisfied by both *schema.ResourceDiff and
// *schema.ResourceData, letting plan-time and apply-time code share the same
// SQL-rendering helpers.
type changeAwareGetter interface {
	Get(string) interface{}
	GetChange(string) (interface{}, interface{})
	HasChange(string) bool
}
