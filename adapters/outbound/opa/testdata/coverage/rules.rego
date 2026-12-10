package custom.cov

import rego.v1

# The test evaluates this rule ...
covered if input.x == 1

# ... and never reaches this one.
uncovered if input.x == 2
