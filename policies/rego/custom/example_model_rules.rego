# Example custom rules. Copy this package into your own bundle directory and
# pass it with --policy-dir; rules see the same input as thureon.ci.
# Example: forbid models with any pickle import outside an allowlist.
package thureon.custom

import rego.v1

allowed_pickle_globals := {"collections.OrderedDict", "torch._utils._rebuild_tensor_v2", "torch.FloatStorage"}

violations contains {"message": sprintf("model %s imports %s, not in the custom allowlist", [f.location, g])} if {
	some f in input.findings
	f.detection_id == "TH-SC-009"
	some g in split(object.get(f.attributes, "globals", ""), ",")
	g != ""
	not g in allowed_pickle_globals
}
