## Health Sentinel IA

OpenEMR privacy and security audit API with Mistral and Gemini tool-calling agents.

### Structure

```
backend/                 # FastAPI application and audit modules
frontend/                # Dashboard HTML, JavaScript, and CSS
.env                     # Local API keys (ignored by Git)
pyproject.toml           # uv dependencies and project configuration
```

### Run locally

1. Configure `MISTRAL_API_KEY` and/or `GEMINI_API_KEY` in `.env`.
2. Start the application:

   ```powershell
   uv run uvicorn backend.main:app --host 0.0.0.0 --port 8000 --reload
   ```

3. Open `http://localhost:8000/`.

### Full database scan sampling

`GET /scan/full-database` uses stratified simple random sampling without
replacement: each table containing text columns is treated as a stratum and
every row in that table has the same chance of selection. The implementation
uses streaming reservoir sampling, so it does not depend on physical row order
or use `ORDER BY RAND()`. Pass `random_seed` to reproduce a particular sample.
