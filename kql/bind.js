// Parse and bind KQL against a declared schema with Microsoft's Kusto.Language.
//   stdin:  {"schema": {table: {column: type}}, "queries": [kql, ...]}
//   stdout: {"version": "...", "results": [{"errors": [{code, message, line}], "columns": [name, ...] | null,
//             "tables": [name, ...], "literals": [{column, table | null, op, values, line}],
//             "operators": [keyword, ...], "windows": [{column, seconds | null, line}],
//             "comments": n, "bare": kql,
//             "logic": {"comparisons": [{column, table | null, op, values, count, negated, anchored, line}],
//                       "approx": [{name, fn, line}], "binned": [{span, names, limits, line}]}}]}
// `literals` are the exact comparisons (== =~ != !~ in in~ !in !in~) of a watched column, here ActionType,
// with string values: the table is the one the column was bound to, null when it has no single table
// (after a union). `tables` are the tables the query reads.
// For a detection rule (huntagent/readiness.py, huntagent/kit.py): `operators` are the query operators used,
// once each in order of first use, with externaldata and datatable; `windows` are the `ago()` bounds put on
// the event time (Timestamp, TimeGenerated), in seconds when the bound is a constant; `comments` counts the
// comments, and `bare` is the query without them, cut along the parser's own tokens so that `//` inside a
// string stays.
// For the logic check (huntagent/logic.py): `logic.comparisons` are the comparisons of any column with plain
// string values (== in has has_any contains startswith ... and their negations), each with the table the
// column was bound to, whether it excludes rows (`negated`: a ! operator or inside not(), but not both) and,
// for an exclusion, whether the same condition also ties the row to a folder, signer or hash (`anchored`).
// `logic.approx` are the dcount()/dcountif() results a later condition compares with a number, and
// `logic.binned` are the thresholds put on what a `summarize ... by bin(time, span)` counted.
// Nothing is executed: a query is text that gets parsed. huntagent/kqlparse.py is the only caller.
const fs = require("fs");
const path = require("path");
const pkg = path.join(__dirname, "node_modules", "@kusto", "language-service-next");
require(path.join(pkg, "bridge.min.js"));
require(path.join(pkg, "Kusto.Language.Bridge.min.js"));

const TYPES = new Set(["datetime", "string", "int", "long", "bool", "dynamic", "guid", "real", "decimal", "timespan"]);
const NAME = /^[A-Za-z_]\w*$/;
const S = Kusto.Language.Symbols;
const X = Kusto.Language.Syntax;
const KIND = {};
for (const k of Object.keys(X.SyntaxKind)) if (typeof X.SyntaxKind[k] === "number") KIND[X.SyntaxKind[k]] = k;
const WATCHED = new Set(["ActionType"]);
const EXACT = new Set(["==", "=~", "!=", "!~", "in", "in~", "!in", "!in~"]);
const EVENT_TIME = new Set(["Timestamp", "TimeGenerated"]);
const SOURCES = { ExternalDataExpression: "externaldata", DataTableExpression: "datatable" };
const COMPARES = new Set([...EXACT, "has", "!has", "has_cs", "!has_cs", "contains", "!contains", "contains_cs",
  "!contains_cs", "startswith", "!startswith", "startswith_cs", "!startswith_cs", "endswith", "!endswith",
  "endswith_cs", "!endswith_cs", "hasprefix", "!hasprefix", "hassuffix", "!hassuffix", "has_any", "has_all"]);
const UNWRAP = new Set(["tolower", "toupper", "tostring", "trim"]);
const ANCHOR = /FolderPath|Signer|Signature|VersionInfo|SHA1|SHA256|MD5|IsSigned|IsTrusted|IsRootSignerMicrosoft/;
const RELATIONAL = new Set(["GreaterThanExpression", "GreaterThanOrEqualExpression", "LessThanExpression",
  "LessThanOrEqualExpression", "EqualExpression", "NotEqualExpression"]);
const NUMBERS = new Set(["long", "int", "real", "decimal"]);
const MAX_VALUES = 60;

function database(schema) {
  const members = new (System.Collections.Generic.List$1(S.Symbol).ctor)();
  for (const [table, columns] of Object.entries(schema)) {
    if (!NAME.test(table)) continue;
    const decl = Object.entries(columns)
      .filter(([name]) => NAME.test(name))
      .map(([name, type]) => `['${name}']: ${TYPES.has(type) ? type : "dynamic"}`);
    members.add(new S.TableSymbol.$ctor7(table, `(${decl.join(", ")})`, ""));
  }
  return new S.DatabaseSymbol.$ctor3("xdr", null, members, false);
}

function analyze(kql, globals) {
  const code = Kusto.Language.KustoCode.ParseAndAnalyze(kql, globals);
  const found = code.GetDiagnostics();
  const errors = [], seen = new Set();
  for (let i = 0; i < found.Count; i++) {
    const d = found.getItem(i);
    if (d.Severity !== "Error") continue;
    const line = kql.slice(0, d.Start).split("\n").length;
    const key = `${line}|${d.Code}|${d.Message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    errors.push({ code: d.Code, message: d.Message, line });
  }
  let columns = null;
  const shape = code.ResultType;
  if (shape && shape.Columns) {
    columns = [];
    for (let i = 0; i < shape.Columns.Count; i++) columns.push(shape.Columns.getItem(i).Name);
  }
  return Object.assign({ errors, columns }, references(kql, code), shape_of(kql, code), uncommented(kql, code),
                       { logic: logic_of(kql, code) });
}

// "1.00:00:00" (a .NET TimeSpan as text) -> seconds; null when it is not one.
function seconds(span) {
  const m = /^(-)?(?:(\d+)\.)?(\d+):(\d+):(\d+)(?:\.\d+)?$/.exec(String(span));
  if (!m) return null;
  const n = ((+(m[2] || 0) * 24 + +m[3]) * 60 + +m[4]) * 60 + +m[5];
  return m[1] ? -n : n;
}

// The event-time column an `ago()` call is compared with (Timestamp > ago(x), Timestamp between (ago(x) .. y)).
function event_time_of(call) {
  for (let up = call.Parent, i = 0; up && i < 2; up = up.Parent, i++) {
    for (const side of [up.Left, up.Right]) {
      const symbol = side && side !== call && side.ReferencedSymbol;
      if (symbol instanceof S.ColumnSymbol && EVENT_TIME.has(symbol.Name)) return symbol.Name;
    }
  }
  return null;
}

function shape_of(kql, code) {
  const operators = [], windows = [];
  try {
    X.SyntaxElement.WalkNodes(code.Syntax, function (n) {
      const kind = KIND[n.Kind];
      const word = n instanceof X.QueryOperator ? n.GetFirstToken().Text : SOURCES[kind];
      if (word && !operators.includes(word)) operators.push(word);
      if (kind !== "FunctionCallExpression" || !n.Name || n.Name.SimpleName !== "ago") return;
      const column = event_time_of(n);
      const args = n.ArgumentList && n.ArgumentList.Expressions;
      if (!column || !args || !args.Count) return;
      const bound = args.getItem(0).Element$1.ConstantValue;
      windows.push({ column, seconds: bound == null ? null : seconds(bound),
                     line: kql.slice(0, n.TextStart).split("\n").length });
    });
  } catch (e) {
    return { operators: [], windows: [] };
  }
  return { operators, windows };
}

// The query without its comments. Whitespace and comments sit between tokens, so each gap is rewritten on
// its own: the comments go, and a gap that held a line break becomes one line break and the indentation
// that followed it. A string is a token, so nothing inside one changes.
function uncommented(kql, code) {
  try {
    let out = "", comments = 0, end = 0;
    for (let t = code.Syntax.GetFirstToken(true), guard = 0; t && guard < 100000; t = t.GetNextToken(true), guard++) {
      const gap = kql.slice(t.TriviaStart, t.TextStart);
      const kept = gap.replace(/\/\/[^\n]*/g, () => { comments++; return ""; });
      out += kept.includes("\n") ? "\n" + kept.slice(kept.lastIndexOf("\n") + 1) : kept;
      out += kql.slice(t.TextStart, t.End);
      end = t.End;
    }
    if (end !== kql.length) return { comments: null, bare: null };      // the walk did not cover the text
    return { comments, bare: comments ? out.trim() : kql };
  } catch (e) {
    return { comments: null, bare: null };
  }
}

// A string literal, or a name bound by `let` to a string or a dynamic array of strings -> its values; else null.
function strings(node) {
  const kind = KIND[node.Kind];
  if (kind === "StringLiteralExpression" || kind === "CompoundStringLiteralExpression") return [String(node.LiteralValue)];
  if (kind === "NameReference" && typeof node.ConstantValue === "string") {
    const text = node.ConstantValue;
    if (node.ResultType && node.ResultType.Name === "dynamic") {
      try {
        const parsed = JSON.parse(text);
        return Array.isArray(parsed) && parsed.every((v) => typeof v === "string") ? parsed : null;
      } catch (e) {
        return null;
      }
    }
    return [text];
  }
  if (kind === "ParenthesizedExpression" && node.Expression) return strings(node.Expression);
  return null;
}

// The right-hand side of a comparison -> its string values, or null when any part is not a plain value.
function values(node) {
  if (KIND[node.Kind] !== "ExpressionList") return strings(node);
  const out = [];
  const list = node.Expressions;
  for (let i = 0; i < list.Count; i++) {
    const part = strings(list.getItem(i).Element$1);
    if (part === null) return null;
    out.push(...part);
  }
  return out;
}

function references(kql, code) {
  const tables = new Set(), literals = [];
  try {
    X.SyntaxElement.WalkNodes(code.Syntax, function (n) {
      const symbol = n.ReferencedSymbol;
      if (KIND[n.Kind] === "NameReference" && symbol instanceof S.TableSymbol) tables.add(symbol.Name);
      const left = n.Left, right = n.Right, op = n.Operator && n.Operator.Text;
      if (!left || !right || !EXACT.has(op)) return;
      const column = left.ReferencedSymbol;
      if (!(column instanceof S.ColumnSymbol) || !WATCHED.has(column.Name)) return;
      const table = code.Globals.GetTable(column);
      const found = values(right);
      // a column the query made itself (extend ActionType = ...) has no table and is not the table's column
      if (found === null || found.length === 0 || (!table && !column.OriginalColumns.Count)) return;
      literals.push({ column: column.Name, table: table ? table.Name : null, op, values: found,
                      line: kql.slice(0, n.TextStart).split("\n").length });
    });
  } catch (e) {
    return { tables: [...tables], literals: [] };      // never cost a query its parse over this
  }
  return { tables: [...tables], literals };
}

// ---- facts for the logic check

function line_of(kql, node) {
  return kql.slice(0, node.TextStart).split("\n").length;
}

function call_name(node) {
  return KIND[node.Kind] === "FunctionCallExpression" && node.Name ? node.Name.SimpleName : null;
}

function first_argument(call) {
  const args = call.ArgumentList && call.ArgumentList.Expressions;
  return args && args.Count ? args.getItem(0).Element$1 : null;
}

// The column a comparison's left side reads: the column itself, or one inside tolower()/tostring().
function column_of(node) {
  for (let i = 0; node && i < 3; i++) {
    const kind = KIND[node.Kind];
    if (kind === "ParenthesizedExpression") { node = node.Expression; continue; }
    if (kind === "FunctionCallExpression" && UNWRAP.has(call_name(node))) { node = first_argument(node); continue; }
    break;
  }
  const symbol = node && KIND[node.Kind] === "NameReference" && node.ReferencedSymbol;
  return symbol instanceof S.ColumnSymbol ? symbol : null;
}

// A number written out, or a name `let` bound to one -> the number; else null.
function number_of(node) {
  if (!node) return null;
  const kind = KIND[node.Kind];
  let text = null;
  if (/^(Long|Int|Real|Decimal)LiteralExpression$/.test(kind)) text = node.toString().trim();
  else if (kind === "NameReference" && node.ConstantValue != null && node.ResultType && NUMBERS.has(node.ResultType.Name))
    text = String(node.ConstantValue);
  if (text === null) return null;
  const n = Number(text);
  return Number.isFinite(n) ? n : null;
}

function refers_to(node, names) {
  let found = false;
  X.SyntaxElement.WalkNodes(node, function (n) {
    if (KIND[n.Kind] === "NameReference" && names.has(n.SimpleName)) found = true;
  });
  return found;
}

function reads_anchor(node, own) {
  let found = false;
  X.SyntaxElement.WalkNodes(node, function (n) {
    const symbol = KIND[n.Kind] === "NameReference" && n.ReferencedSymbol;
    if (symbol instanceof S.ColumnSymbol && symbol.Name !== own && ANCHOR.test(symbol.Name)) found = true;
  });
  return found;
}

// Is this comparison an exclusion, and if so does the same condition tie it to a folder, signer or hash?
// `X !in (list)` keeps a row unless its name is listed, wherever it runs. `not(X in (list) and Path ...)`
// and `X !in (list) or Path !startswith ...` drop a row only when the name and the place both fit.
function exclusion(node, op, own) {
  let nots = 0, inner_not = null, inner_or = null;
  for (let up = node.Parent; up && !(up instanceof X.QueryOperator); up = up.Parent) {
    if (call_name(up) === "not") { nots++; inner_not = inner_not || up; }
    if (KIND[up.Kind] === "OrExpression" && !inner_or) inner_or = up;
  }
  const by_operator = op.startsWith("!"), by_not = nots % 2 === 1;
  if (by_operator === by_not) return { negated: false, anchored: false };      // neither, or a double negative
  const scope = by_not ? inner_not : inner_or;
  return { negated: true, anchored: !!scope && reads_anchor(scope, own) };
}

// `relation`: a comparison node. One side a name from `names`, the other a number -> {name, limit}; else null.
function threshold(relation, names) {
  for (const [a, b] of [[relation.Left, relation.Right], [relation.Right, relation.Left]]) {
    if (a && KIND[a.Kind] === "NameReference" && names.has(a.SimpleName)) {
      const limit = number_of(b);
      if (limit !== null) return { name: a.SimpleName, limit };
    }
  }
  return null;
}

// The names a summarize gives its aggregates, and the `bin(time, span)` it groups by, if any.
function summarize_shape(node) {
  const names = new Set();
  let span = null;
  const aggregates = node.Aggregates;
  for (let i = 0; aggregates && i < aggregates.Count; i++) {
    const e = aggregates.getItem(i).Element$1;
    if (KIND[e.Kind] === "SimpleNamedExpression" && e.Name) names.add(e.Name.SimpleName);
  }
  const by = node.ByClause && node.ByClause.Expressions;
  for (let i = 0; by && i < by.Count; i++) {
    let e = by.getItem(i).Element$1;
    if (KIND[e.Kind] === "SimpleNamedExpression") e = e.Expression;
    if (!["bin", "bin_at", "floor"].includes(call_name(e))) continue;
    const args = e.ArgumentList.Expressions;
    const first = args.Count > 1 ? args.getItem(0).Element$1 : null;
    if (first && first.ResultType && first.ResultType.Name === "datetime") span = args.getItem(1).Element$1.toString().trim();
  }
  return { names, span };
}

// After `summarize ... by bin(time, span)`: the later `where` conditions of the same pipeline that compare
// what it counted, or a value computed from that, with a number.
function binned_thresholds(node, kql) {
  const { names, span } = summarize_shape(node);
  if (!span || !names.size) return null;
  const hit = [], limits = [];
  for (let below = node.Parent, up = below && below.Parent;
       up && KIND[up.Kind] === "PipeExpression" && up.Expression === below; below = up, up = up.Parent) {
    const next = up.Operator, kind = KIND[next.Kind];
    if (kind === "SummarizeOperator") break;
    if (kind === "ExtendOperator" || kind === "ProjectOperator") {
      X.SyntaxElement.WalkNodes(next, function (n) {
        if (KIND[n.Kind] === "SimpleNamedExpression" && n.Name && refers_to(n.Expression, names)) names.add(n.Name.SimpleName);
      });
    }
    if (kind !== "FilterOperator") continue;
    X.SyntaxElement.WalkNodes(next, function (n) {
      const found = RELATIONAL.has(KIND[n.Kind]) && threshold(n, names);
      if (found && !hit.includes(found.name)) { hit.push(found.name); limits.push(found.limit); }
    });
  }
  return hit.length ? { span, names: hit, limits, line: line_of(kql, node) } : null;
}

function logic_of(kql, code) {
  const comparisons = [], approx = [], binned = [], estimates = new Map();
  try {
    X.SyntaxElement.WalkNodes(code.Syntax, function (n) {        // the names given to dcount() results
      if (KIND[n.Kind] !== "SimpleNamedExpression" || !n.Name) return;
      const fn = call_name(n.Expression);
      if (fn === "dcount" || fn === "dcountif") estimates.set(n.Name.SimpleName, fn);
    });
    const names = new Set(estimates.keys());
    X.SyntaxElement.WalkNodes(code.Syntax, function (n) {
      const kind = KIND[n.Kind];
      if (kind === "SummarizeOperator") {
        const found = binned_thresholds(n, kql);
        if (found) binned.push(found);
      }
      if (RELATIONAL.has(kind)) {
        const found = threshold(n, names);
        if (found && !approx.some((a) => a.name === found.name))
          approx.push({ name: found.name, fn: estimates.get(found.name), line: line_of(kql, n) });
      }
      const op = n.Left && n.Right && n.Operator && n.Operator.Text;
      if (!op || !COMPARES.has(op)) return;
      const column = column_of(n.Left);
      const found = column && values(n.Right);
      if (!found || !found.length) return;
      const table = code.Globals.GetTable(column);
      comparisons.push(Object.assign(
        { column: column.Name, table: table ? table.Name : null, op, values: found.slice(0, MAX_VALUES), count: found.length },
        exclusion(n, op, column.Name), { line: line_of(kql, n) }));
    });
  } catch (e) {
    return { comparisons: [], approx: [], binned: [] };      // never cost a query its parse over this
  }
  return { comparisons, approx, binned };
}

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const globals = Kusto.Language.GlobalState.Default.WithDatabase(database(input.schema));
const version = JSON.parse(fs.readFileSync(path.join(pkg, "package.json"), "utf8")).version;
process.stdout.write(JSON.stringify({ version, results: input.queries.map((q) => analyze(String(q), globals)) }));
