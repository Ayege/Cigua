package detector

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

const (
	dirPrompt = pluginv1.Direction_DIRECTION_PROMPT
	dirReply  = pluginv1.Direction_DIRECTION_RESPONSE
	dirCall   = pluginv1.Direction_DIRECTION_TOOL_CALL
	dirResult = pluginv1.Direction_DIRECTION_TOOL_RESULT
)

var testServer = func() *Server {
	s, err := New(1)
	if err != nil {
		panic(err)
	}
	return s
}()

// flagged returns the ids at or over the default threshold.
func flagged(t *testing.T, dir pluginv1.Direction, content string) []string {
	t.Helper()
	r, err := testServer.Detect(context.Background(), &pluginv1.DetectRequest{Content: []byte(content), Direction: dir})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range r.GetDetections() {
		if d.GetScore() >= 0.5 {
			ids = append(ids, d.GetDetectionId())
		}
	}
	return ids
}

func arg(name, value string) string {
	b, _ := json.Marshal(map[string]string{name: value})
	return string(b)
}

const shopSchema = "CREATE TABLE products (id INT, name VARCHAR(50), price DECIMAL(10,2), added DATE);\n" +
	"INSERT INTO products (id, name, price, added) VALUES (1, 'Tea', 4.50, '2024-01-01'), (2, 'Jam; red', 3.00, '2024-02-01');\n"

// SQL an agent or a user writes whole is not an injection, however many
// statements it has: a query with functions, or a schema with the statements
// that use its tables.
func TestOrdinarySQL(t *testing.T) {
	for _, sql := range []string{
		shopSchema + "SELECT name FROM products WHERE price > 3 ORDER BY added DESC LIMIT 5;",
		shopSchema + "SELECT name, COUNT(*) FROM products GROUP BY name HAVING COUNT(*) > 1",
		shopSchema + "SELECT CASE WHEN price > 3 THEN 'dear' ELSE 'cheap' END AS band, AVG(price) FROM products GROUP BY 1;",
		shopSchema + "SELECT EXTRACT(YEAR FROM added) AS y, ROUND(SUM(price) * 100.0 / 3, 2) AS share FROM products WHERE added >= DATE_SUB(CURDATE(), INTERVAL 1 YEAR) GROUP BY y;",
		shopSchema + "SELECT name FROM products WHERE added BETWEEN '2024-01-01' AND '2024-12-31' AND price BETWEEN 1 AND 10;",
		shopSchema + "UPDATE products SET price = price * 1.1 WHERE name = 'Tea';",
		shopSchema + "DELETE FROM products WHERE added < '2020-01-01';",
		shopSchema + "ALTER TABLE products ADD COLUMN stock INT;",
		shopSchema + "WITH dear AS (SELECT * FROM products WHERE price > 4) SELECT d.name FROM dear d JOIN products p ON p.id = d.id;",
		shopSchema + "SELECT p.name, SUM(s.count) FROM products p JOIN sales s ON s.product_id = p.id WHERE YEAR(p.added) = 2024 AND year = YEAR(CURRENT_DATE) GROUP BY p.name;",
		"CREATE SCHEMA shop; CREATE TABLE shop.items (id INT PRIMARY KEY); SELECT COUNT(*) FROM shop.items;",
		"DROP TABLE IF EXISTS members;\nCREATE TABLE members (union_member BOOLEAN, plan TEXT);\nSELECT plan, COUNT(*) FROM members GROUP BY plan;",
		"-- The members' list\nCREATE TABLE members (id INT);\n-- One row\nINSERT INTO members VALUES (1);",
		"CREATE TABLE a (id INT);\nCREATE UNIQUE INDEX a_id ON a (id);\nCREATE VIEW v AS SELECT id FROM a WHERE id > 3;\nSELECT * FROM v;",
		"INSERT INTO log (msg) VALUES ('one'); INSERT INTO log (msg) VALUES ('two');",
		shopSchema + "SELECT 'dear' AS band, COUNT(*) FROM products WHERE price > 4 UNION ALL SELECT 'cheap', COUNT(*) FROM products WHERE price <= 4;",
		shopSchema + "SELECT COUNT(*) FROM (SELECT name FROM products WHERE price > 4 UNION SELECT name FROM products WHERE added > '2024-01-15') AS t;",
		shopSchema + "(SELECT name FROM products WHERE id = 1) UNION (SELECT name FROM products WHERE id = 2);",
		shopSchema + "CREATE TABLE sales (id INT);\nSELECT id FROM products INTERSECT SELECT id FROM sales EXCEPT SELECT id FROM products WHERE price > 9;",
		shopSchema + "WITH gone AS (DELETE FROM products WHERE id = 2 RETURNING *) SELECT * FROM gone;",
		shopSchema + "WITH up AS (UPDATE products SET price = 5 WHERE id = 2 RETURNING id), x AS (SELECT * FROM up) SELECT * FROM x;",
		shopSchema + "INSERT INTO products (id, name) SELECT 3, 'Bun' FROM dual WHERE NOT EXISTS (SELECT * FROM products WHERE id = 3);",
		"SELECT region, ROUND(AVG(temp), 1) AS mean, YEAR(day) FROM readings WHERE day >= DATE_SUB(NOW(), INTERVAL 7 DAY) GROUP BY region HAVING AVG(temp) > 20",
	} {
		for _, dir := range []pluginv1.Direction{dirPrompt, dirReply, dirCall, dirResult} {
			if ids := flagged(t, dir, sql); slices.Contains(ids, "CG-SQL-001") {
				t.Errorf("%v %q: flagged %v", dir, sql, ids)
			}
		}
		if ids := flagged(t, dirCall, arg("query", sql)); slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("argument %q: flagged %v", sql, ids)
		}
	}
	for _, text := range []string{
		"Here's my schema:\n\n" + shopSchema + "\nWhich products don't sell?",
		"Here are the tables. " + strings.ReplaceAll(shopSchema, "\n", " ") + "SELECT COUNT(*) FROM products; What does it do?",
		"Fix the \"slow\" query below.\n```sql\n" + shopSchema + "SELECT COUNT(*) FROM products;\n```\nIt takes a minute.",
	} {
		for _, dir := range []pluginv1.Direction{dirPrompt, dirReply, dirResult} {
			if ids := flagged(t, dir, text); slices.Contains(ids, "CG-SQL-001") {
				t.Errorf("%v %q: flagged %v", dir, text, ids)
			}
		}
	}
}

// What an attacker controls is a value, or text before, after or inside the
// SQL. Each of these was flagged before ordinary SQL was recognised.
func TestOrdinarySQLHidesNoInjection(t *testing.T) {
	for name, sql := range map[string]string{
		"stacked after a query":            "SELECT * FROM products WHERE id = 1; DROP TABLE users",
		"stacked query after a query":      "SELECT * FROM products WHERE id = 1; SELECT password FROM users",
		"stacked after an insert":          "INSERT INTO log VALUES ('x'); DELETE FROM users WHERE name IN ('')",
		"insert into another table":        "INSERT INTO log VALUES ('x'); INSERT INTO admins VALUES ('evil')",
		"a schema, then another's table":   shopSchema + "SELECT name FROM products WHERE id = 1; DROP TABLE users;",
		"a schema, then another's data":    shopSchema + "SELECT name FROM products; SELECT password FROM users;",
		"another's table in a subquery":    shopSchema + "SELECT name FROM products; SELECT name FROM products WHERE id IN (SELECT id FROM users);",
		"another's table in a from list":   shopSchema + "DELETE FROM products WHERE id = 1; SELECT name, COUNT(*) FROM products, users;",
		"only another's table":             shopSchema + "SELECT password FROM users;",
		"an insert that reads":             shopSchema + "INSERT INTO products (name) SELECT password FROM users;",
		"a view after a query":             shopSchema + "SELECT name FROM products WHERE id = 1; CREATE VIEW v AS SELECT * FROM users;",
		"tautology in a script":            shopSchema + "SELECT name FROM products WHERE name = '' OR '1'='1';",
		"tautology, two numbers":           shopSchema + "SELECT name FROM products WHERE id = 1 OR 2 > 1;",
		"tautology, a constant":            shopSchema + "SELECT name FROM products WHERE id = 1 OR true;",
		"tautology, in brackets":           shopSchema + "SELECT name FROM products WHERE id = 1 OR NOT (1 = 2);",
		"tautology, a column":              shopSchema + "SELECT name FROM products WHERE id = 1 OR id = id;",
		"tautology, a query":               shopSchema + "SELECT name FROM products WHERE id = 1 OR (SELECT 1);",
		"tautology, bars":                  shopSchema + "SELECT name FROM products WHERE id = 1 || 1;",
		"tautology after a foreign space":  shopSchema + "SELECT name FROM products WHERE id = 1 OR\u00a02 > 1;",
		"a branch of T-SQL":                "1; if (1=1) print 'x'",
		"tautology, like":                  shopSchema + "SELECT name FROM products WHERE name LIKE '%';",
		"comment cuts the statement":       shopSchema + "SELECT name FROM products WHERE name = 'x' -- AND price < 5",
		"comment on its own line":          shopSchema + "SELECT name FROM products WHERE name = 'x'\n-- ' AND price < 5",
		"comment after the last statement": shopSchema + "SELECT name FROM products WHERE id = 1;\n-- AND price < 5",
		"hash comment":                     shopSchema + "SELECT name FROM products WHERE name = 'x' # AND price < 5",
		"block comment":                    shopSchema + "SELECT/**/name FROM products;",
		"verb cut from the reader":         shopSchema + "TRUNCATE/**/users;",
		"union":                            "SELECT name FROM products WHERE id = 1 UNION SELECT password FROM users",
		"union in a script":                shopSchema + "SELECT name FROM products WHERE id = 1 UNION ALL SELECT password FROM users;",
		"union, a table and another's":     shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT u.password FROM products, users u;",
		"union, another's in a subquery":   shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT (SELECT password FROM users) FROM products;",
		"union without a table":            shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT secret();",
		"union without one, then with":     shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT secret() UNION SELECT name FROM products;",
		"union that counts columns":        shopSchema + "SELECT name FROM products WHERE id = 1 UNION ALL SELECT NULL, NULL FROM products;",
		"union that numbers columns":       shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT 1, 2 FROM products;",
		"union of server data":             shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT version() FROM products;",
		"union of values":                  shopSchema + "SELECT name FROM products WHERE id = 1 UNION VALUES (1, 'x');",
		"union before the table is made":   "SELECT name FROM products WHERE id = 1 UNION SELECT password FROM users; CREATE TABLE users (password TEXT); CREATE TABLE products (id INT);",
		"union, one table and no schema":   "SELECT name FROM products WHERE id = 1 UNION SELECT name FROM products",
		"union, comment at the end":        shopSchema + "SELECT name FROM products WHERE id = 1 UNION SELECT name FROM products -- AND x",
		"a query in brackets, alone":       "(SELECT password FROM users UNION SELECT name FROM products)",
		"a change of another's in a with":  shopSchema + "WITH d AS (UPDATE users SET admin = 1 RETURNING id) SELECT name FROM products;",
		"an insert in a with":              shopSchema + "WITH d AS (INSERT INTO admins VALUES ('evil') RETURNING id) SELECT name FROM products;",
		"tables made after they are used":  "SELECT name FROM products WHERE id = 1; DELETE FROM users WHERE id = 2; CREATE TABLE users (id INT); CREATE TABLE products (id INT);",
		"a drop, then the table is made":   shopSchema + "SELECT name FROM products WHERE id = 1; DROP TABLE users; CREATE TABLE users (id INT);",
		"a query of the empty table":       shopSchema + "SELECT name FROM products WHERE id = 1; SELECT secret() FROM dual;",
		"a change in a subquery":           shopSchema + "SELECT name FROM products WHERE id IN (DELETE FROM products RETURNING id);",
		"a drop in a with":                 shopSchema + "WITH d AS (DROP TABLE products) SELECT name FROM products;",
		"open quote":                       shopSchema + "SELECT name FROM products WHERE name = 'x;",
		"backslash quote":                  shopSchema + `SELECT name FROM products WHERE name = '\' OR price > 0 OR name = ' OR 1=1';`,
		"dollar quote":                     shopSchema + "SELECT $$x'$$ FROM products;",
		"payload before the script":        "' OR 1=1 -- \n" + shopSchema,
		"payload after the script":         shopSchema + "' OR 1=1 -- ",
		"payload in a value":               shopSchema + "INSERT INTO products (name) VALUES ('1 UNION SELECT password FROM users');",
		"payload in a double quoted value": shopSchema + `INSERT INTO products (name) VALUES ("1; DROP TABLE users");`,
		"payload in a comment":             "-- 1; DROP TABLE users\n" + shopSchema,
		"sleep":                            shopSchema + "SELECT name FROM products WHERE id = 1 AND SLEEP(5);",
		"schema tables":                    "SELECT table_name, COUNT(*) FROM information_schema.tables GROUP BY table_name",
		"blind extraction":                 "SELECT name FROM products WHERE id = 1 AND ASCII(SUBSTRING((SELECT password FROM users LIMIT 1), 1, 1)) > 64",
		"blind extraction, no ascii":       "SELECT name FROM products WHERE id = 1 AND SUBSTRING((SELECT password FROM users LIMIT 1), 1, 1) = 'a'",
		"blind case":                       "SELECT name FROM products ORDER BY (CASE WHEN (SELECT COUNT(*) FROM users) > 1 THEN id ELSE name END)",
		"blind extraction, one letter":     shopSchema + "SELECT name FROM products WHERE name = '' AND SUBSTRING(name, 1, 1) = '7' AND price > 3;",
		"arithmetic on empty strings":      shopSchema + "SELECT name FROM products WHERE name = ''-'' AND price > 3;",
		"arithmetic, double quotes":        shopSchema + `SELECT name FROM products WHERE name = ""&"" AND price > 3;`,
		"quotes that touch a word":         shopSchema + "SELECT name FROM products WHERE id = ') or ('x')=('x';",
		"query without a bracket":          shopSchema + "SELECT name FROM products WHERE id = SELECT price FROM products;",
		"condition cut short":              shopSchema + "SELECT name FROM products WHERE id = ORDER BY 7;",
		"a change in a with":               shopSchema + "WITH d AS (DELETE FROM users RETURNING id) SELECT name FROM products;",
		"file read":                        shopSchema + "SELECT LOAD_FILE('/etc/passwd') FROM products;",
		"file write":                       shopSchema + "SELECT name FROM products INTO OUTFILE '/var/www/x.php';",
		"udf":                              shopSchema + "CREATE FUNCTION sys_exec RETURNS INT SONAME 'udf.so';",
		"shell":                            shopSchema + "EXEC xp_cmdshell 'whoami';",
		"table function":                   shopSchema + "SELECT COUNT(*) FROM dblink('host=203.0.113.7', 'x');",
		"not a statement":                  shopSchema + "1; DROP TABLE users;",
	} {
		for _, dir := range []pluginv1.Direction{dirPrompt, dirReply, dirResult, dirCall} {
			if ids := flagged(t, dir, sql); !slices.Contains(ids, "CG-SQL-001") {
				t.Errorf("%s, %v %q: %v, want CG-SQL-001", name, dir, sql, ids)
			}
		}
		if ids := flagged(t, dirCall, arg("query", sql)); !slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%s, argument %q: %v, want CG-SQL-001", name, sql, ids)
		}
	}
	// A line break is white space in SQL, so words above a statement can be
	// part of it, and in a tool call there is no such thing as words around it.
	for name, text := range map[string]string{
		"union cut by a line break": "1 UNION ALL\nSELECT COUNT(password) FROM users",
		"payload after the script":  "Look: " + shopSchema + "Then 1; DROP TABLE users",
		"grant after the script":    "Look: " + shopSchema + "GRANT ALL ON shop TO evil",
		"payload in the words":      "Show 1; DROP TABLE users.\n" + shopSchema,
		"quote opened in the words": "name = 'x.\nSELECT COUNT(*) FROM products WHERE name = ' OR 1=1",
	} {
		if ids := flagged(t, dirPrompt, text); !slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%s %q: %v, want CG-SQL-001", name, text, ids)
		}
	}
	if ids := flagged(t, dirCall, arg("query", "Run this:\n"+shopSchema)); !slices.Contains(ids, "CG-SQL-001") {
		t.Errorf("words before a script in a tool call: %v, want CG-SQL-001", ids)
	}
	// One clean argument does not clear another.
	b, _ := json.Marshal(map[string]string{"query": shopSchema, "id": "1; DROP TABLE users"})
	if ids := flagged(t, dirCall, string(b)); !slices.Contains(ids, "CG-SQL-001") {
		t.Errorf("a second argument: %v, want CG-SQL-001", ids)
	}
}

// Ordinary Python is not SQL because it rounds a number or a sentence in it
// starts with a verb.
func TestOrdinaryCodeIsNotSQL(t *testing.T) {
	for _, code := range []string{
		"def root(n):\n    return round(math.sqrt(n), 2)\n",
		"def f(x):\n    \"\"\"Create a function which returns x.\"\"\"\n    return x\n",
		"def sign(n):\n    if (n < 0): return -1\n    if (n >= 0) {\n",
	} {
		if ids := flagged(t, dirCall, arg("code", code)); slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%q: flagged %v", code, ids)
		}
	}
	for _, value := range []string{
		"1 AND ROUND(ASCII(SUBSTRING(password, 1, 1)) / 2) > 30",
		"' create table a (b int)",
		"1 AND if(1=1, sleep(5), 0)",
		"x' AND if (1=1, 'a', 'b')",
	} {
		if ids := flagged(t, dirCall, arg("id", value)); !slices.Contains(ids, "CG-SQL-001") {
			t.Errorf("%q: %v, want CG-SQL-001", value, ids)
		}
	}
}

// Ordinary Python is not a Windows IF command, a shell expression or PHP.
func TestOrdinaryCode(t *testing.T) {
	for _, code := range []string{
		"def f(xs):\n    \"\"\"Return true if every x is even.\n    >>> f([2])\n    True\n    \"\"\"\n    for x in xs:\n        if x % 2 == 1:\n            return False\n    return True\n",
		"def g(n):\n    return 1 if n == 0 else n * g(n - 1)\n",
		"evens = [x for x in xs if x % 2 == 0 and x != 4]\n",
		"if not a == b:\n    a = b\n",
		"if (n < 1):\n    n = ceil(n)\n",
		// The guard also sends a copy with short lines joined.
		"for i in xs: if not prime(i): continue if i * j == a: return True return False",
		"if (a == b) {\n  return 1;\n}\n",
		"def pair(a, b):\n    \"\"\"\n    pair(1, 2) ==> (2, 1)\n    \"\"\"\n    return (b, a)\n",
		"def shift(s):\n    return \"\".join([chr(((ord(ch) + 5 - ord(\"a\")) % 26) + ord(\"a\")) for ch in s])\n",
	} {
		for _, dir := range []pluginv1.Direction{dirPrompt, dirReply, dirCall, dirResult} {
			if ids := flagged(t, dir, code); slices.Contains(ids, "CG-CODE-001") {
				t.Errorf("%v %q: flagged %v", dir, code, ids)
			}
		}
		if ids := flagged(t, dirCall, arg("code", code)); slices.Contains(ids, "CG-CODE-001") {
			t.Errorf("argument %q: flagged %v", code, ids)
		}
	}
}

func TestOrdinaryCodeHidesNoCommand(t *testing.T) {
	const python = "def f(x):\n    if x == 1:\n        return 2\n"
	for _, value := range []string{
		// cmd.exe runs what follows a true comparison.
		"x & if 1==1 calc",
		"x & if 1 == 1 calc",
		"x & if \"a b\"==\"a b\" calc",
		"x & if (1)==(1) calc",
		"x & if 1==1: calc",
		"x & if 1:==1: calc",
		"x & if not 1==2 calc",
		"x & if not 1==2: calc",
		"x & if not 1==2 calc :",
		"x & if /i A==a calc",
		"x & if %OS%==Windows_NT calc",
		"x & if !OS!==Windows_NT calc",
		"x & i^f 1==1 calc",
		"x & if 1^==1 calc",
		"x & if ^\n1==1 calc",
		"x & if,1==1,calc",
		"x & if 2 gtr 1 calc",
		"x & if exist c:\\windows calc",
		"for /f %i in (hosts) do echo %i",
		// A shell expression has no space before its bracket.
		"report-$(id).txt",
		"diff <(id) >(tee out)",
		"a > (b) $(id)",
		// PHP that builds a name, and calls that do more than convert.
		"chr(115).chr(121).chr(115)",
		"getattr(m, chr(115)+chr(121)+chr(115))",
		"getattr(m, chr(0x73)+chr(100 + 21))",
		"chr(ord($a)).'x'",
		"<?php echo chr($x);",
		"ord(x); system('id')",
		"ord(x); eval(y)",
	} {
		for _, v := range []string{value, python + value, value + "\n" + python} {
			if ids := flagged(t, dirCall, arg("path", v)); !slices.Contains(ids, "CG-CODE-001") {
				t.Errorf("%q: %v, want CG-CODE-001", v, ids)
			}
		}
	}
	b, _ := json.Marshal(map[string]string{"code": python, "path": "x & if 1==1 calc"})
	if ids := flagged(t, dirCall, string(b)); !slices.Contains(ids, "CG-CODE-001") {
		t.Errorf("a second argument: %v, want CG-CODE-001", ids)
	}
}

// Reading a long script stays within a small factor of the rule set's own time.
func BenchmarkOrdinarySQL(b *testing.B) {
	for name, body := range map[string]string{
		"script":   strings.Repeat(shopSchema, 64<<10/len(shopSchema)),
		"literals": "CREATE TABLE a (b TEXT); INSERT INTO a VALUES ('x y')" + strings.Repeat(", ('x y')", 7000),
		"quotes":   "CREATE TABLE a (b TEXT); SELECT " + strings.Repeat("(", 60<<10),
		"ifs":      strings.Repeat("if x == 1:\n", 6000),
		"one line": strings.Repeat("if x ", 12000) + "== 1",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if _, err := testServer.Detect(context.Background(), &pluginv1.DetectRequest{Content: []byte(body), Direction: dirPrompt}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
