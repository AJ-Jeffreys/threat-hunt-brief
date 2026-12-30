from huntagent import schema

PAGE = """
<h2>Schema</h2>
<table>
<thead><tr><th>Column name</th><th>Data type</th><th>Description</th></tr></thead>
<tbody>
<tr><td><code>Timestamp</code> *</td><td><code>datetime</code></td><td>Date and time</td></tr>
<tr><td><code>AccountUpn</code></td><td><code>string</code></td><td>UPN</td></tr>
<tr><td><code>AssignedRoles</code>*</td><td><code>dynamic</code></td><td>Roles</td></tr>
<tr><td><code>IsAccountEnabled</code></td><td><code>boolean</code></td><td>Enabled</td></tr>
<tr><td><code>ReportId</code></td><td><code>long</code></td><td>Id</td></tr>
<tr><td><code>RemovableMediaInfo</code></td><td><code>object</code></td><td>Media</td></tr>
<tr><td><code>ActionCategory</code></td><td><code>enum</code></td><td>Category</td></tr>
<tr><td><code>Strange</code></td><td><code>quaternion</code></td><td>?</td></tr>
</tbody></table>
<p>* Only in Microsoft Sentinel.</p>
<table><tr><td><code>NotAColumn</code></td><td><code>string</code></td><td>second table on the page</td></tr></table>
"""


def test_a_footnoted_column_is_kept():
    # IdentityInfo lost 26 of 51 columns to this: Learn marks some names with an asterisk
    cols = schema.parse_columns(PAGE)
    assert "Timestamp" in cols and "AssignedRoles" in cols


def test_each_column_carries_its_kusto_type():
    cols = schema.parse_columns(PAGE)
    assert cols["Timestamp"] == "datetime" and cols["AccountUpn"] == "string" and cols["ReportId"] == "long"
    assert cols["IsAccountEnabled"] == "bool"          # Learn writes "boolean", Kusto says bool
    assert cols["RemovableMediaInfo"] == "dynamic"     # Learn's "object"
    assert cols["ActionCategory"] == "string"          # Learn's "enum"


def test_a_type_nobody_recognises_becomes_dynamic_so_the_parser_does_not_guess():
    assert schema.parse_columns(PAGE)["Strange"] == "dynamic"


def test_only_the_first_table_on_the_page_is_the_schema():
    assert "NotAColumn" not in schema.parse_columns(PAGE)


def test_a_page_without_a_table_gives_no_columns():
    assert schema.parse_columns("<p>moved</p>") == {}


def test_typed_tells_a_schema_with_types_from_a_bare_list_of_names():
    assert schema.typed({"T": {"A": "string"}})
    assert not schema.typed({"T": ["A"]})
    assert not schema.typed({}) and not schema.typed(None)


def test_describe_lists_columns_per_table_and_marks_every_type_that_is_not_string():
    cols = {"DeviceProcessEvents": {"Timestamp": "datetime", "FileName": "string", "ProcessId": "long"},
            "EmailEvents": {"Subject": "string"}}
    text = schema.describe(cols, ["EmailEvents", "DeviceProcessEvents", "NoSchemaOnFile"])
    assert text.splitlines() == ["DeviceProcessEvents: Timestamp (datetime), FileName, ProcessId (long)",
                                 "EmailEvents: Subject"]


def test_describe_still_lists_names_when_the_schema_has_no_types():
    assert schema.describe({"T": ["A", "B"]}, ["T"]) == "T: A, B"


# --- 3.0 stage 3: documented ActionType values (config/action_types.json, tools/refresh_action_types.py)

UPSTREAM = {"source": "https://xdrinternals.com/ActionTypeSchema-latest.json",
            "tables": [{"tableName": "UrlClickEvents", "actionTypes": ["ClickBlocked", "ClickAllowed", "ClickAllowed", " "]},
                       {"tableName": "IdentityDirectoryEvents", "actionTypes": ["Group Membership changed"]},
                       {"tableName": "Not A Table!", "actionTypes": ["x"]},
                       {"tableName": "DeviceInfo", "actionTypes": []},
                       {"actionTypes": ["orphan"]}]}


def test_action_types_are_read_per_table_sorted_and_deduplicated():
    assert schema.parse_action_types(UPSTREAM) == {"IdentityDirectoryEvents": ["Group Membership changed"],
                                                   "UrlClickEvents": ["ClickAllowed", "ClickBlocked"]}


def test_action_types_accept_the_site_s_own_export_shape():
    site = [{"TableName": "DeviceLogonEvents", "ActionTypes": ["LogonSuccess", "LogonFailed"]}]
    assert schema.parse_action_types(site) == {"DeviceLogonEvents": ["LogonFailed", "LogonSuccess"]}


def test_action_types_from_something_else_entirely_are_empty_not_an_error():
    assert schema.parse_action_types({"message": "Not Found"}) == {}
    assert schema.parse_action_types("<html>") == {}


def test_describe_action_types_lists_only_the_tables_asked_for_that_have_a_list():
    documented = {"UrlClickEvents": ["ClickAllowed", "ClickBlocked"], "DeviceLogonEvents": ["LogonFailed"]}
    assert schema.describe_action_types(documented, ["UrlClickEvents", "CloudAppEvents"]) == (
        "UrlClickEvents: ClickAllowed, ClickBlocked")
    assert schema.describe_action_types(documented, ["CloudAppEvents"]) == ""
    assert schema.describe_action_types({}, ["UrlClickEvents"]) == ""

