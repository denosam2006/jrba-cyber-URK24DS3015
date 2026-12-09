# Incident Report – Sembaruthi Pharmacy

**Prepared for:** Arul Selvam  
**Incident date:** 17–18 November 2026  
**Severity:** High

## 1. Summary

A suspicious account activity incident was identified on the Sembaruthi Pharmacy Linux server (`pharm-web01`). The external IP address `203.0.113.45` generated repeated failed login attempts before successfully accessing the accounts `backup` and `support` using password authentication. A suspicious web request pattern was also identified from `203.0.113.77`.

The successful logins after repeated failures indicate a possible account compromise.

## 2. Timeline

| Time | Source | IP | Activity | Details |
|---|---|---|---|---|
| 17 Nov 2026, 22:14:02 | Web | 203.0.113.77 | GET 404 | /.env |
| 18 Nov 2026, 02:10:03–02:17:23 | Auth | 203.0.113.45 | Failed | 41 failed attempts |
| 18 Nov 2026, 02:19:07 | Auth | 203.0.113.45 | Accepted | backup login |
| 18 Nov 2026, 02:47:30 | Auth | 203.0.113.45 | Accepted | support login |
| 18 Nov 2026, 10:05:12 | Auth | - | sudo | nginx restart |

The nginx restart may be legitimate administrative maintenance and should be verified with the system administrator.

## 3. Impact

The attacker may have gained access to the `backup` and `support` accounts. The available logs do not prove which files or records were accessed, modified, or copied. Further investigation is required to determine the actual impact.

## 4. Containment – First Hour

- Restrict access from the suspicious external IP address.
- Disable or temporarily lock the affected accounts.
- Reset their passwords using secure procedures.
- Preserve authentication and web server logs.
- Notify the system administrator and incident response team.

## 5. Eradication and Recovery

- Investigate the affected accounts and their activities.
- Remove unauthorised accounts, keys, or scheduled tasks if found.
- Review SSH and web server configurations.
- Restore affected systems from verified clean backups if necessary.
- Monitor authentication logs for repeated suspicious activity.

## 6. Lessons Learned

- Enforce multi-factor authentication.
- Disable password-based SSH authentication where practical.
- Use strong, unique passwords.
- Implement account lockout and rate-limiting controls.
- Monitor suspicious login patterns and unusual web requests.
- Review user accounts and permissions regularly.