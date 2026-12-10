# Security Helper Bug Report

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---|---|---|---|---|---|
| 1 | defang() | Only the first dot is replaced. | replace() used a count of 1. | Removed the count argument to replace every dot. | Pytest assertion comparing the expected defanged URL. |
| 2 | is_private_ip() | 100.64.0.1 is incorrectly identified as private. | Used ip.startswith("10"). | Checked only the three RFC1918 private IPv4 ranges. | Pytest with private and non-private IP addresses. |
| 3 | shannon_entropy() | Entropy is calculated incorrectly. | Used log10 instead of log2. | Replaced math.log10() with math.log2(). | Pytest with known entropy values. |
| 4 | roundup() | CVSS scores are rounded to the nearest decimal instead of upward. | Used Python round(). | Used math.ceil() with a small floating-point tolerance. | Pytest with CVSS rounding examples. |
| 5 | cvss_severity() | A score of 9.0 is classified as High. | Used score <= 9.0 for High. | Changed the boundary to score < 9.0. | Pytest with severity boundary values. |
| 6 | parse_syslog_ts() | Padded single-digit dates cause a ValueError. | Used split(" "), which does not handle repeated spaces. | Used split() to handle multiple spaces. | Pytest with "Nov  8 02:10:03". |