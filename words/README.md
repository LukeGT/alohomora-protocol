# Words for the backup password

| File | What it is |
| --- | --- |
| `generated.txt` | The words that the app makes a backup password of: six different ones, drawn again in the rare case that the rule refuses them. It is the EFF's "large wordlist" by Joseph Bonneau, without its dice numbers, from <https://www.eff.org/dice>, under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) |
| `common.txt` | Words that anybody would guess first |
| `worthless.txt` | Words that add nothing |
| `rows.txt` | Rows and phrases of which three words or more add nothing |

The rule is at `backup_password_bits` in [`backup_password.rs`](../rust/src/backup_password.rs), and in Kotlin in [`BackupPassword.kt`](../kotlin/src/main/kotlin/com/alohomora/protocol/BackupPassword.kt).
