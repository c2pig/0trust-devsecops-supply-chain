# 0trust-devsecops-supply-chain

Workbench 3 · Cloud-Native DevSecOps & Continuous GRC — `https://new-lab.0trust.dev/devsecops-supply-chain`.
Consolidates Legacy Lab 4 (`devsecops-gatekeeper`) and Lab 8 (`grc-compliance`). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```bash
npm ci            # needs NODE_AUTH_TOKEN for @c2pig/* packages (or link a 0trust.dev checkout's node_modules)
npm run dev       # SPA :5186 + API :6186
opa test policies/ && npm run build:policy
npm test && npm run build
```
