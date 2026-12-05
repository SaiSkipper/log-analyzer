# Access log report

| Metric | Value |
|---|---|
| Period | 2026-11-29 00:00 → 2026-11-30 23:59 (+0300) |
| Requests | 6,055 |
| Malformed lines | 16 |
| Unique IPs | 325 |
| Data sent | 122.6 MB |
| Error rate | 2.6% |

## Status codes

| Status | Requests | Share |
|---|---:|---:|
| 200 | 5,543 | 91.5% |
| 302 | 1 | 0.0% |
| 304 | 355 | 5.9% |
| 400 | 5 | 0.1% |
| 401 | 45 | 0.7% |
| 403 | 2 | 0.0% |
| 404 | 75 | 1.2% |
| 500 | 20 | 0.3% |
| 503 | 9 | 0.1% |

## Top IPs

| # | IP | Requests |
|---:|---|---:|
| 1 | 10.66.249.79 | 145 |
| 2 | 10.4.151.90 | 141 |
| 3 | 10.5.198.96 | 130 |
| 4 | 10.10.10.212 | 128 |
| 5 | 10.0.42.113 | 122 |

## Top pages

| # | Path | Requests |
|---:|---|---:|
| 1 | `/` | 1,059 |
| 2 | `/products` | 849 |
| 3 | `/api/v1/items` | 512 |
| 4 | `/cart` | 366 |
| 5 | `/static/js/app.js` | 355 |

## Most frequent errors

| Status | Path | Count |
|---|---|---:|
| 401 | `/login` | 45 |
| 500 | `/products` | 13 |
| 503 | `/api/v1/items` | 9 |
| 500 | `/checkout` | 7 |
| 404 | `/products/928` | 3 |

## Security findings (6)

| IP | Category | Requests | Example |
|---|---|---:|---|
| 198.51.100.23 | Brute-force login | 45 | `/login` |
| 203.0.113.200 | Scanner (many 404s) | 30 | `/.env` |
| 203.0.113.66 | SQL injection | 24 | `/products?id=1 UNION SELECT username, password FROM users--` |
| 203.0.113.200 | Sensitive file probe | 10 | `/.env` |
| 198.51.100.77 | Cross-site scripting | 5 | `/search?q="><img src=x onerror=alert(1)>` |
| 198.51.100.77 | Path traversal | 5 | `/download?file=../../../../etc/passwd` |
