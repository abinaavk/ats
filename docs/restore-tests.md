# Do the backups come back?

ATS restores its own backups to find out (`ats_restore_test.py`). Every day, for every service and every database it manages, the newest
backup on the server is restored in a place of its own and opened:

| | What is done | What is counted |
|---|---|---|
| A service | The archive is unpacked in a private folder beside the backups, the way a real restore does it. Every SQLite database in it goes through SQLite's integrity check, as the service's own user | files, tables, rows |
| A managed database | A PostgreSQL of its own is made for these minutes, with its own folder and no port, and the dump is loaded there | tables, rows |
| A Docker Compose app | The archive of its volumes is unpacked too. Its SQLite databases are checked; a PostgreSQL or MySQL of its own is checked for missing files, not started | files, tables, rows |

Your sites keep running, nothing live is written to, and what was unpacked is deleted again. Once a week the newest copy on Google Drive is
fetched, decrypted and tested in the same way.

| Result | Means |
|---|---|
| Came back | It was restored and everything in it opens |
| Not complete | It was restored, but a file the service had at that time is not in it. The file is named |
| Did not come back | It is damaged or does not load. The reason is given |
| Could not be tested | There was no room, or Google Drive did not answer. It is tried again the next day |

All but the first raise an alert (the "Backups" kind) over the channels set in the Monitor or ATS, and the alert clears with the next good
test. After a bad result the next backup, or the next copy on Google Drive, is tested as soon as it is there. In the Monitor the results are in **Settings → Backups → Do the backups come back?**, on a service's **Backups** tab and on
each database, with a **Test** button for one backup. Daily, weekly or off is chosen per server.

Not covered: whether the app itself works with what came back, and what was never in a backup (an app that keeps files outside its database
folder, Docker volumes ATS does not know).

## The keys

Copies that leave the server are encrypted (`openssl enc -aes-256-cbc -pbkdf2`) with a key that is only on the server, in `.backup_key` in
its backup folder. **Keep a copy of that key somewhere else**, or the copies on Google Drive are worth nothing when the server's disk dies. The
Monitor shows the keys of all servers and its own under **Recovery keys**, and says which ones were never kept.

On a new server, add the old server's key there. Older copies open with it again, and new ones use the new server's own key. By hand, without ATS:

```
openssl enc -d -aes-256-cbc -pbkdf2 -in shop_20270101_020000.zip.enc -out shop.zip -pass file:key.txt
```

## Operations

`backups.tests.list {name?}`, `backups.tests.set {every: day|week|off}`, `backups.verify {name, id}`, `databases.backup.test {id}`,
`backups.key`, `backups.key.add {key}`, and `backups.fetch {name, ticket}` / `databases.backup.fetch {pg, ticket}`, with which a server gets a
backup back that the Monitor had uploaded: it lands in the server's ordinary list, and restoring it is a separate step.
