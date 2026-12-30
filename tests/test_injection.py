import time
import unittest

from minisiem.injection import _without_comments, excerpt, find_injections, simplify

ATTACKS = {
    "sqli": [
        "/p?id=1' OR '1'='1", "/p?id=1+UNION+SELECT+1,2", "/p?id=1/**/UnIoN/**/SeLeCt/**/1",
        "/p?id=1/*!50000UNION*//*!50000SELECT*/1", "/p?id=1%2527%20or%201%3D1", "/p?id=1 or 1=1",
        "/p?u=admin'--", "/p?u=admin'%23", "/p?id=1 order by 5--", "/p?id=sleep(5)", "/p?id=1;drop table x",
        "/p?id=(select a from b)", "/p?id=1' and '1' like '1", "/p?id=1%a0union%a0select 1",
        "/p?id=%u0027 or 1=1",
        "/p?id=1) or (1=1", "/p?id=1'||'1'='1", "/p?id=1' waitfor delay '0:0:5", "/p?id=1 union(select 1)",
        "/p?id=1'/*x*/or/*y*/1=1", "/p?a=1%00' or 1=1", "/p?id=' or ''='", "/p?id=1/* union select 1"],
    "xss": [
        "/s?q=<script>x</script>", "/s?q=%3Cimg src=x onerror=x%3E", "/s?q=%253Csvg/onload=x%253E",
        '/s?q=" onmouseover="x', "/s?u=javascript:x", "/s?q=<ScRiPt >", "/s?q=<details open ontoggle=x>",
        "/s?q='><b/onclick=x>", "/s?q=alert(1)"],
    "path_traversal": [
        "/a?f=../../secret", "/a?f=%2e%2e%2f%2e%2e%2fx", "/cgi-bin/.%2e/.%2e/x", "/a?f=..\\..\\x",
        "/a?f=php://filter/x", "/a?f=/etc/passwd", "/a?f=....//....//x"],
}
ORDINARY = [
    "/", "/blog/union-select-committee", "/recherche?q=rock+and+roll", "/q?a=tom+or+jerry",
    "/q?q=l'ordre+et+la+paix", "/shop?onsale=1&online=2", "/javascript/app.js", "/docs/select-from-list",
    "/q?q=o'reilly+and+sons", "/scripts/main.js", "/q?q=union+europeenne", "/a?sort=order+by+date",
    "/q?q=it's+on+sale=yes", "/a?next=/a/../b", "/img/alert.png", "/q?q=drop+table", "/q?q=1+and+2",
    '/q?q="salut"', "/q?q=insert+coin;update", "/q?filter[a]=1&b=2", '/q?q="a"+or+"b"',
    "/q?q=sql+select+*+from+table", "/q?q=l'or+et+l'argent", "/q?q=d'or+is+gold", '/q?q="a"&b=+onsale=1',
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", "https://www.exemple.fr/?q=select",
]


class InjectionTest(unittest.TestCase):
    def test_attacks(self):
        for kind, texts in ATTACKS.items():
            for text in texts:
                self.assertIn(kind, find_injections(text), text)

    def test_ordinary_texts(self):
        for text in ORDINARY:
            self.assertEqual(find_injections(text), [], text)

    def test_fields_are_checked_separately(self):
        self.assertEqual(find_injections("/a'", "or 1", "=1"), [])
        self.assertEqual(find_injections("/", "", "x' or 1=1"), ["sqli"])

    def test_simplify(self):
        self.assertEqual(simplify("A%2520B\t\n C"), "a b c")
        self.assertEqual(_without_comments("a/*x*/b/*!50000c*/d/*e"), "a b c d e")

    def test_attack_between_comment_marks(self):
        # Pour le serveur, ce sont trois paramètres : l'attaque est bien exécutée
        for kind, attack in (("sqli", "1' or 1=1"), ("xss", "<script>x</script>"),
                             ("path_traversal", "../../x")):
            self.assertEqual(find_injections(f"/p?a=/*&q={attack}&b=*/"), [kind])

    def test_comments_do_not_cross_parameters(self):
        self.assertEqual(find_injections("/p?a=/*&id=1 union/**/select 1,2"), ["sqli"])
        for query in ("/*?id=1 union/**/select 1", "?a/*=1 union/**/select 1",
                      "?a=/*&id=1 union/*?*/select 1",
                      "?a/*=1 union/*=*/select 1", "?a=/*&id=1 union/*=*/select 1"):
            self.assertEqual(find_injections("/p" + query), ["sqli"], query)
        self.assertEqual(find_injections("/s?q=';alert/**/(1)//"), ["xss"])

    def test_excerpt_hides_other_parameters(self):
        self.assertEqual(excerpt("/p?password=abc&q=<script>&token=def"), "/p?q=<script>&[...]")
        self.assertEqual(excerpt("/../../x?token=abc"), "/../../x?[...]")
        self.assertEqual(excerpt("/p?q=<script>"), "/p?q=<script>")
        # Attaque répartie sur deux paramètres : seuls les noms sont montrés
        self.assertEqual(excerpt("/p?a=union&b=2&token=abc"), "/p?a=***&b=***&token=***")
        # L'attaque vise le champ du mot de passe, ou une adresse qui contient un jeton
        self.assertEqual(excerpt("/p?p%61ssword=abc' or 1=1"), "/p?***")
        self.assertEqual(excerpt("/p?password=abc' or 1=1"), "/p?password=***")
        for query in ("password%3Dabc<script>", "password%3Dabc' or 1=1", "u=javascript:x%23token=abc",
                      "u=token=abc<script>", "a=union&abc", "abc&a=union"):
            self.assertNotIn("abc", excerpt("/p?" + query), query)
        self.assertEqual(excerpt("/p?u=javascript:x%26token%3Dabc"), "/p?u=***")
        self.assertNotIn("abc", excerpt("/p?" + "x=<script>&" * 200 + "token=abc"))

    def test_hostile_text_is_fast(self):
        start = time.perf_counter()
        for text in ("'", "/*", "/*!", "union ", "(select ", "' or ", "<", '" on', "../", "%25", "' ", "or 1",
                     "or 'aaaaaaa", "%u0025", "/*&", "&/**/", '" onaaa ', "& onaaa=", ".", "document."):
            find_injections(text * (200_000 // len(text)))
        self.assertLess(time.perf_counter() - start, 10)


if __name__ == "__main__":
    unittest.main()
