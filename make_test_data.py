"""Creates fake secrets at run time, so none are stored in the repository."""
import os

os.makedirs("testdata", exist_ok=True)
files = {
    ".env": "AWS_KEY=" + "AKIA" + "ABCDEFGHIJKLMNOP" + "\nDB_PASSWORD=" + "NotARealPass123" + "\n",
    "app.py": 'api_key = "' + "abc123def456ghi789jkl" + '"\nprint("hello world")\n',
    "config.json": '{"token": "' + "ghp_" + "a1B2c3D4e5F6" * 3 + '"}\n',
    "clean.py": "def add(a, b):\n    return a + b\n",
}
for name, text in files.items():
    with open(os.path.join("testdata", name), "w") as fh:
        fh.write(text)
print("Created testdata/")
