from grok_diff_guardian.diff_parser import parse_unified_diff


SAMPLE_DIFF = """diff --git a/app/service.py b/app/service.py
index 1111111..2222222 100644
--- a/app/service.py
+++ b/app/service.py
@@ -10,2 +10,4 @@ def old_helper():
 def run_task(user_input):
-    return user_input
+    cmd = f"echo {user_input}"
+    return eval(cmd)
diff --git a/new_mod.py b/new_mod.py
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/new_mod.py
@@ -0,0 +1,2 @@
+def ping():
+    return "pong"
"""


def test_parse_unified_diff_tracks_files_and_lines():
    files = parse_unified_diff(SAMPLE_DIFF)
    assert len(files) == 2

    svc = files[0]
    assert svc.path == "app/service.py"
    assert not svc.is_new
    assert svc.total_added == 2
    assert svc.total_removed == 1
    assert svc.added_line_numbers == [11, 12]

    new_mod = files[1]
    assert new_mod.path == "new_mod.py"
    assert new_mod.is_new
    assert new_mod.added_line_numbers == [1, 2]
