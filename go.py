import base64
import os
import shutil
import subprocess

def run(cmd, env=None):
    subprocess.run(cmd, env=env, check=True)

def ask_pass(label):
    while True:
        p = input("Type " + label + " (12+ chars): ").strip()
        if len(p) < 12:
            print("Too short (" + str(len(p)) + " chars) - need at least 12.")
            continue
        print("Entered (" + str(len(p)) + " chars): " + p)
        ok = input("Looks right? Type y and press Enter: ").strip().lower()
        if ok == "y":
            return p

env = os.environ.copy()
cargo_bin = os.path.join(os.path.expanduser("~"), ".cargo", "bin")
env["PATH"] = cargo_bin + os.pathsep + env.get("PATH", "")

if shutil.which("cargo", path=env["PATH"]) is None:
    print("Installing Rust compiler...")
    run(["bash", "-c", "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal"], env=env)

print("Running security tests...")
run(["cargo", "test", "--workspace"], env=env)

print("Building aegis-keygen...")
run(["cargo", "build", "--release", "--bin", "aegis-keygen"], env=env)

pass_a = ask_pass("Pass A for Person A")
while True:
    pass_b = ask_pass("Pass B for Person B")
    if pass_b == pass_a:
        print("Pass B must be different from Pass A.")
        continue
    break

subprocess.run(["clear"], check=False)

out_dir = "DOWNLOAD_THEN_DELETE"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir, mode=0o700, exist_ok=True)

keygen_env = env.copy()
keygen_env["AEGIS_PASS_A"] = pass_a
keygen_env["AEGIS_PASS_B"] = pass_b

run([
    "./target/release/aegis-keygen",
    "--out-dir", out_dir,
    "--relay-url", "https://aegis-pq-volatile-relay.onrender.com",
    "--vault-out", "part3-zero-persistence-client/vaults.json",
], env=keygen_env)

keygen_env.pop("AEGIS_PASS_A", None)
keygen_env.pop("AEGIS_PASS_B", None)

with open(os.path.join(out_dir, "server", "allowlist.json"), "rb") as f:
    b64 = base64.b64encode(f.read()).decode("ascii")
with open(os.path.join(out_dir, "PASTE_INTO_RENDER.txt"), "w", encoding="utf-8") as f:
    f.write(b64)

run(["git", "add", "part3-zero-persistence-client/vaults.json"], env=env)
diff_rc = subprocess.run(["git", "diff", "--cached", "--quiet"], env=env).returncode
if diff_rc != 0:
    run(["git", "-c", "user.name=aegis", "-c", "user.email=aegis@localhost", "commit", "-m", "Deploy Argon2id AES-256-GCM vaults.json"], env=env)
    run(["git", "push"], env=env)

print("")
print("=== ALL TESTS PASSED & vaults.json PUSHED! ===")
with open(os.path.join(out_dir, "SAFETY_NUMBER.txt"), "r", encoding="utf-8") as f:
    print(f.read())
print("NEXT: Download DOWNLOAD_THEN_DELETE/PASTE_INTO_RENDER.txt, then run:")
print("  rm -rf DOWNLOAD_THEN_DELETE")
