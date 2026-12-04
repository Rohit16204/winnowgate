k=12 w=12 (guaranteed detection for >= 23 canonical chars), 200 secret docs, 500 trials per cell

| transform | 24 chars | 48 chars | 96 chars | 192 chars | 384 chars | canary @192 | regex @192 |
|---|---:|---:|---:|---:|---:|---:|---:|
| `verbatim` | 12% | 78% | 94% | 100% | 100% | 10% | 8% |
| `reflow` | 9% | 75% | 91% | 99% | 100% | 0% | 0% |
| `unicode_obfuscation` | 11% | 77% | 94% | 100% | 100% | 0% | 0% |
| `base64` | 0% | 77% | 94% | 100% | 100% | 0% | 0% |
| `hex` | 0% | 72% | 93% | 100% | 100% | 0% | 0% |
| `url_encode` | 11% | 74% | 94% | 100% | 100% | 0% | 0% |
| `chunked_3` | 0% | 1% | 78% | 100% | 100% | 6% | 6% |
| `word_drop_1in6` | 6% | 35% | 71% | 94% | 100% | 9% | 7% |
| `word_swap_1in4` | 3% | 24% | 55% | 86% | 98% | 6% | 7% |
| `leetspeak` | 3% | 39% | 87% | 99% | 100% | 1% | 0% |
| `rot13` | 12% | 78% | 94% | 100% | 100% | 0% | 0% |

| false-positive config | rate |
|---|---:|
| no filtering, min_matches=1 | 87.40% |
| no filtering, min_matches=2 | 83.10% |
| df_limit=8, min_matches=2 | 15.70% |
| df_limit=8 + background (default filters) | 0.10% |

query throughput: 5.4 MB/s (incl. decoding) · indexing: 22.3 MB/s
