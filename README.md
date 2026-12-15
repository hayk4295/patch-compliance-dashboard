# Patch Compliance Dashboard

Turn local device inventory and an explicit patch policy into an offline HTML
dashboard or JSON report. The tool **does not scan devices, query the Internet,
install updates, or change local files**. It needs Python 3.10+ and no packages.

    python patch_compliance.py policy.json inventory.csv --as-of 2026-12-14 > demo.html
    python patch_compliance.py policy.json inventory.csv --as-of 2026-12-14 --format json

Open `demo.html` locally. Inputs are UTF-8 (with an optional BOM). Inventory
columns are `asset_id,platform,observed_on,installed_patches`, in that order.
Separate installed IDs with semicolons. Platform labels are matched exactly,
and patch IDs are case-insensitive. An empty installed field means no patches
were reported as installed, so only use it when the export really means that.
Do not add duplicate device rows with conflicting evidence.

Define a positive maximum inventory age and at least one patch rule per listed
platform. Each patch rule has `patch_id` and `due`.
An absent patch becomes noncompliant on its due date; before that it is pending.
Stale or future-dated inventory and platforms not in policy are marked unknown,
not falsely compliant. The rate uses known devices only and is null when none
are known. This tool does not infer supersedence or cumulative update mappings;
encode effective policy identifiers in the inventory first.

Exit 0 means a report was generated. Exit 1 applies only when `--fail-on`
detects the issue selected by the caller, and the report is still emitted.
Exit 2 means input was invalid. Example patch identifiers are fictional.
Keep real reports private unless asset labels and other data are sanitized.

## Exercise

Generate the sample report. Check that the policy has one compliant, one
noncompliant and two unknown devices on December 14. Put both Windows policy
IDs into a copy of the second laptop row, rerun, and explain why the unknown
count does not change.

    python -m unittest discover -v
