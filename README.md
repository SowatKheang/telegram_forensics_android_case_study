# Telegram Forensics under End-to-End Encryption (E2EE)

**Artifact Analysis on Android Device**

A digital forensics case study investigating which residual artifacts persist on an Android device after Cloud Chat and Secret Chat (E2EE) usage in Telegram v12, including what survives after in-app message deletion.

**Authors:** Sowat Kheang · Prof. Dr. Vesna Dimitrova
**Affiliation:** Faculty of Computer Science and Engineering, Ss. Cyril and Methodius University, Skopje, North Macedonia
**Funding:** ERASMUS MUNDUS — Project CyberMACS (#101082683)

---

## Overview

Telegram is one of the top-five most-downloaded apps worldwide with over one billion active users, and supports two chat modes: the default `Cloud Chat` and `Secret Chat`, the latter protected by `MTProto v2 end-to-end encryption` with on-device key storage. This creates a forensic paradox: privacy is strong because the keys never leave the device, but recovery is computationally infeasible for the same reason. The open question is what residual metadata still persists, and whether deleted messages leave any trace at all.

This study answers that question across four scenarios on Android 13, at both the system level (via ALEAPP) and the application level (via Telegram's `cache4.db` SQLite database).

## Motivation

Telegram is fast, easy to use, and unlike most messaging platforms, places no restrictions on the file types users can share, including executables. That combination makes it a frequent vehicle for cybercriminals, scammers, and threat actors, and a recurring target in digital forensic investigations. Understanding exactly what an investigator can and cannot recover from a seized Android device running modern Telegram is therefore a practical question, not just an academic one.

## Research Questions

1. What artifacts does Telegram leave at the operating-system level, and how do Cloud vs Secret chats differ?
2. What persists inside Telegram's local SQLite database (`cache4.db`)?
3. What happens to those artifacts when the user deletes messages from inside the app?
4. Is deleted-record recovery via SQLite WAL/freelist (as shown in prior work on older versions) still feasible against Telegram v12?

## Methodology

### Experimental scenarios

| ID | Scenario |
|----|----------|
| S1 | Cloud Chat |
| S2 | Cloud Chat + Deleted Messages |
| S3 | Secret Chat (E2EE) |
| S4 | Secret Chat + Deleted Messages |

Each scenario is examined at two layers:

- **System level** : full Android backup parsed with ALEAPP.
- **Application level** : direct inspection of `data/data/org.telegram.messenger/` with DB Browser for SQLite and a custom BLOB decoder.

### Environment and tools (at the time of case study)

| Tool | Version | Purpose |
|------|---------|---------|
| Android Emulator (Pixel 4, API 33) | Android 13 | Rooted test device |
| Telegram for Android | v12 | Target application |
| ALEAPP GUI | 3.4.0 | System-level log parser |
| DB Browser for SQLite | 3.13.1 | Application-level DB analysis |
| ADB | 1.0.41 | Backup extraction |
| Python | 3.13.4 | Custom BLOB decoder |

## Reproducing the experiments

### 1. Set up a rooted Android emulator

1. Create a new Android emulator (Pixel 4, API 33) in Android Studio.
2. Root it using rootAVD: <https://gitlab.com/newbit/rootAVD/>
3. Sign in to Google Play Store on the emulator and install Telegram.

### 2. Install analysis tooling on the host

- ALEAPP: <https://github.com/abrignoni/ALEAPP>
- DB Browser for SQLite: <https://sqlitebrowser.org/>

### 3. Extract a backup over the network with `nc` + `tar`

On the host, start a netcat listener (choose your own port):

```bash
# For a full system backup to feed ALEAPP
nc -l <PORT> > full_backup.tar

# For a Telegram-only backup for application-level analysis
nc -l <PORT> > telegram_backup.tar
```

On the emulator (`adb shell`, then `su`):

```bash
# Full backup
tar -cvp data --exclude=*sock | nc <HOST_IP> <PORT>

# Telegram-only backup
tar -cvp data/data/org.telegram.messenger --exclude=*sock | nc <HOST_IP> <PORT>
```

### 4. Parse with ALEAPP (system level)

Open ALEAPP GUI, point it at `full_backup.tar`, choose an output folder, and run all modules. The HTML report exposes app metadata, recent activity, install date, timezone, Telegram account, SIM info, and storage metadata.

### 5. Inspect `cache4.db` (application level)

```bash
tar -xvf telegram_backup.tar
# Open: data/data/org.telegram.messenger/files/cache4.db
```

Open `cache4.db` in DB Browser for SQLite. The tables of interest are `messages_v2`, `media_v4`, and `enc_chats`.

### 6. Decode message BLOBs

```bash
python3 scripts/parse_cache4_db.py parse-blob "<HEX_STRING>"
```

The decoder dumps raw hex, ASCII strings, and emoji sequences from a message's `data` BLOB. File-attachment BLOBs use an additional encoding layer that is not yet decoded — see Future Work.

## Key findings

### System level (ALEAPP)

| | Cloud Chat | Secret Chat (E2EE) |
|---|---|---|
| Recent activity entries | Captured | **Absent** |
| App metadata (version, install date, package) | Captured | Captured |
| OS-level logs after in-app deletion | Persist | No additional traces |
| Message content in logs | Not present | Not present |

E2EE substantially reduces system-level artifact visibility. ALEAPP captures cloud-chat activity reliably; secret-chat activity is effectively masked at the OS log layer.

### Application level : `cache4.db`

The primary database lives at `data/data/org.telegram.messenger/cache4.db`. Three tables matter most:

- **`messages_v2`** : stores **both** `Cloud` and `Secret chat` text. Same table, same BLOB structure. The `mid` (message ID) column is the giveaway: sequential small integers for Cloud (1, 2, 3…), and irregular large/negative values for Secret (e.g. `-210014`), reflecting a local E2EE session counter rather than a server ID.
- **`media_v4`** : media metadata (FK to `messages_v2`, user, timestamp, type, BLOB).
- **`enc_chats`** : secret-chat sessions, including the negotiated MTProto 2.0 `authkey`, Diffie-Hellman parameter `g`, and the key-exchange date. Without the authkey, decryption is computationally infeasible.

All message content lives in serialized BLOBs in the `data` column. Plain text and emoji are recoverable with the custom Python decoder; file-attachment BLOBs are not.

### File storage layout

| Cloud Chat | Secret Chat (E2EE) |
|---|---|
| `files/Telegram/` with named subdirectories (Audio, Documents, Files, Images, Stories, Video) | `data/media/0/Android/data/org.telegram.messenger/cache/` — flat directory, no subdirs |
| Original filenames preserved | Filenames do not indicate type |
| Easy forensic identification by type | Complicates forensic recovery |

### What happens after deletion

| Artifact | Behavior on deletion |
|---|---|
| `messages_v2` / `media_v4` records | **Removed** — no deletion log is written |
| Non-contiguous `mid` values | **Persist** — the only indirect evidence that messages ever existed |
| `file_to_path.db` entries | **Persist** — path survives, file content is gone |

### WAL recovery is no longer feasible

Vasilaras et al. (2022) recovered deleted records from Telegram v7.9.3 by inspecting the SQLite WAL journal. Replicating their approach against Telegram v12 on Android 13 does not work: Telegram has eliminated WAL/freelist retention of deleted records. SQLite-level deleted-record carving against modern Telegram should be treated as out of scope until proven otherwise.

## Artifact visibility summary

| Artifact | Cloud | Cloud + Delete | Secret | Secret + Delete |
|---|---|---|---|---|
| ALEAPP Recent Activity | Present | Present | Absent | Absent |
| `messages_v2` records | Full | Removed | Irregular IDs | Removed |
| `media_v4` records | Full | Removed | Present | Removed |
| `enc_chats` | — | — | Auth key | Auth key |
| File content on disk | Named | Deleted | Cache | Deleted |
| `file_to_path.db` | Full | Path only | Full | Path only |
| ID gap evidence | — | Present | — | Present |
| Deletion log | None | None | None | None |

## Conclusions

1. ALEAPP captures cloud-chat activity at the system level. E2EE secret chats leave no recent-activity traces in system logs.
2. `cache4.db` (`messages_v2`, `media_v4`, `enc_chats`) persists key structural artifacts for both chat types, but content is stored as BLOBs.
3. Secret-chat messages live in `messages_v2` alongside cloud messages and are distinguishable by irregular, large `mid` values that indicate E2EE session origin.
4. Deletion fully removes records and writes no log. The only residual evidence is non-contiguous `mid` values in `messages_v2` and path remnants in `file_to_path.db`.
5. WAL-based recovery that worked on Telegram v7.9.3 is no longer feasible on v12.

## Scope and limitations

- Android only — Telegram Desktop and iOS were not analyzed.
- Rooted emulator only — not validated on a physical device.
- No network packet analysis.
- File-attachment BLOB decoder is incomplete.

## Future work

- Validate on a real rooted Android device.
- Integrate commercial tools (e.g. Cellebrite UFED) for cross-validation.
- Build a lightweight one-shot backup + decode tool.
- Cross-platform iOS comparison via iLEAPP.
- Complete the file-attachment BLOB decoder.

## Related work

| Year | Authors | Contribution |
|---|---|---|
| 2017 | Anglano et al. | First systematic Telegram forensics on Android; established `cache4.db` as the primary artifact |
| 2022 | Raza & Hassan | Chat artifacts and media storage in Android virtual environments |
| 2022 | Cahyadi et al. | Comparative WhatsApp vs Telegram forensics on non-rooted devices |
| 2023 | Heath et al. | Ephemeral messaging: metadata persists despite disappearing messages |
| 2025 | Onik et al. | Systematic review of E2EE messaging forensics; identifies open gaps |
| 2025 | Jaeckel et al. | Detailed Telegram forensics on iOS: local DB, cache, backup artifacts |

**Research gap addressed:** No prior work validated a head-to-head comparison of artifact persistence across Cloud vs Secret chats — including the deletion case — on an up-to-date Android version with modern Telegram.

## Acknowledgments

This work was supported by the ERASMUS MUNDUS programme — Project CyberMACS (#101082683).

## License

To be determined, please contact the authors before redistribution.

## TODO
- Publish the Parsing tool