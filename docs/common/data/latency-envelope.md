Measured on veho 0.3.1-SNAPSHOT-3e87bd3 (commit `3e87bd3`), 2026-11-28, 2026-11-29.

| Cell | RTT (ms) | Jitter (%) | Loss (%) | Claimed | Spurious elections | Spurious demotions | Accept p50 (ms) | Accept p99 (ms) | Failover (s) | Adoption (s) | Jobs done | Verdict |
| :----------------- | ------: | -------: | -----: | :------ | ---------: | ---------: | ----------: | ----------: | --------: | --------: | -----: | :----------------- |
| A-rtt100-j0 | 100 | 0 | 0 | yes | 0 | 0 | 212 | 422 | 31 | 69 | 318 | pass |
| A-rtt100-j10 | 100 | 10 | 0 | yes | 0 | 0 | 218 | 422 | 38 | 63 | 273 | pass |
| A-rtt100-j25 | 100 | 25 | 0 | yes | 0 | 0 | 226 | 444 | 35 | 66 | 207 | pass |
| A-rtt100-j50 | 100 | 50 | 0 | no | 0 | 0 | 238 | 709 | 44 | 72 | 130 | outside the claims |
| A-rtt100-jshift | 100 | shift | 0 | no | 0 | 0 | 271 | 421 | 42 | 67 | 303 | outside the claims |
| A-rtt200-j0 | 200 | 0 | 0 | yes | 0 | 0 | 412 | 824 | 35 | 68 | 270 | pass |
| A-rtt200-j10 | 200 | 10 | 0 | yes | 0 | 0 | 426 | 843 | 41 | 77 | 222 | pass |
| A-rtt200-j25 | 200 | 25 | 0 | yes | 0 | 0 | 450 | 864 | 41 | 58 | 177 | pass |
| A-rtt200-j50 | 200 | 50 | 0 | no | 0 | 0 | 501 | 1212 | 47 | 70 | 117 | outside the claims |
| A-rtt200-jshift | 200 | shift | 0 | no | 0 | 0 | 530 | 1052 | 42 | 67 | 245 | outside the claims |
