import os
ns = {}
exec(open("/repo/artifacts/seedloop_evolve_2026-10-15/v2_routesAB/final_evolved/rep7/_gen_final_7.py").read(), ns)
gen = ns.get("generate", lambda: [])()
out = "/repo/artifacts/seedloop_evolve_2026-10-15/v2_routesAB/final_evolved/rep7/seeds"
os.makedirs(out, exist_ok=True)
n = 0
for i, b in enumerate(gen):
    if isinstance(b, (bytes, bytearray)):
        with open(os.path.join(out, "seed_{:04d}".format(i)), "wb") as f:
            f.write(bytes(b))
        n += 1
print("WROTE={}".format(n))
