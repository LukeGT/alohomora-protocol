# Alohomora protocol

The messages that an Alohomora host and phone exchange, as one schema with test vectors.
The host daemon ([`alohomora-service`](https://github.com/LukeGT/alohomora-service), Rust, GPL-3.0) and the Android app ([`alohomora-app`](https://github.com/LukeGT/alohomora-app), Kotlin, Apache-2.0) both build from it, and neither can change the protocol alone.
The relay ([`alohomora-web-service`](https://github.com/LukeGT/alohomora-web-service), Apache-2.0) carries these messages inside end-to-end TLS 1.3 and defines its own outer framing.

See [`SECURITY.md`](SECURITY.md) for the protocol threat model and vulnerability reporting, and [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines.

## What is here

| Path | What it holds |
| --- | --- |
| [`schema/alohomora.proto`](schema/alohomora.proto) | Every message, the rules for loading one, and, as comments, every input that is hashed, signed or encrypted |
| [`schema/rules.proto`](schema/rules.proto) | The options that carry lengths and limits |
| `fixtures/<message type>/` | Messages as JSON and as the bytes on the wire |
| [`words/`](words) | The words of the backup password, and those that make one weak |
| `vectors/` | Whole approvals step by step, pairing, frames, backup passwords, and what must be refused. All keys are for tests only |
| [`tools/generate.py`](tools/generate.py) | Writes `fixtures/` and `vectors/` |
| [`rust/`](rust) | A crate: the generated types, `load`, and the rule for backup passwords |
| [`kotlin/`](kotlin) | A Gradle build: the generated types one `load…` function for each message that arrives as bytes of its own, and the rule for backup passwords |

Neither library does any cryptography.
The conformance tests of [Rust](rust/tests/conformance.rs) and [Kotlin](kotlin/src/test/kotlin/com/alohomora/protocol/ConformanceTest.kt) do, to show that common libraries of both languages agree with the vectors.
The daemon and the app should run the same vectors against their own code.

Not here: the frames between either side and the relay, the messages between the daemon's own processes, and the records in the host's store.

## Using it

Include this repository as a git submodule, so that each side names the exact commit it was built from.
Nothing is published, and no generated code is committed: each build generates its own.

```sh
git submodule add https://github.com/LukeGT/alohomora-protocol protocol
```

**Rust**, in `Cargo.toml`.
No `protoc` is needed.

```toml
alohomora-protocol = { path = "protocol/rust" }
```

```rust
let message: HostMessage = alohomora_protocol::load(bytes)?;
```

**Android**, in `settings.gradle.kts` and the module's `build.gradle.kts`:

```kotlin
includeBuild("protocol/kotlin")
```

```kotlin
implementation("com.alohomora:protocol")
```

```kotlin
val message = loadHostMessage(bytes)
```

Always read through these functions.
Decoding directly hides what the user should have been told:

- `prost` drops unknown fields, and Wire keeps them without a word.
- Both keep only the last value if a field is there twice.
- Wire turns text that is not UTF-8 into replacement characters, and drops groups, an old kind of field.
  [`Shape.kt`](kotlin/src/main/kotlin/com/alohomora/protocol/Shape.kt) therefore looks at the bytes themselves, before the other rules are checked.

## Changing a message

There is no version number, and no negotiation: the fields that are present say what a message is.
Hosts and phones are updated at different times, so once the schema is frozen:

1. **Add a field; never change one.**
   A field keeps its number, type, unit and format for good.
   For anything else, add another field.
   Mark the number and the name of a removed one `reserved`.
2. **Readers come first.**
   A reader refuses a field that it does not know, so release the side that reads it, wait, and only then release the side that writes it.
   Move the submodule forward in that order.
3. **Decide what absence means.**
   Older writers leave the new field out, so the load functions have to accept that.
   A new message field or enum therefore needs `optional` at first.
4. **Nothing secret goes into `ApprovalRequest`**, because it is compressed.
5. Add the rule to the schema as an option where one exists, and to [`Load.kt`](kotlin/src/main/kotlin/com/alohomora/protocol/Load.kt) and `Shape.kt` by hand.
   The Rust loader reads the options itself.
6. Add the field to a fixture in `tools/generate.py`, which refuses to run while any field or enum value is in none.
   It also breaks every rule of the schema once, on every path in the fixtures, so a check that the Kotlin loader lacks fails its tests.
7. Run the generator and the tests, and review the changes to `fixtures/` and `vectors/`.
   **A change to an existing file there is a change that breaks older peers.**

While this is a draft, fields may still be changed and renumbered.

## Checks

CI runs these:

```sh
uvx ruff@0.15.0 check tools && uvx ruff@0.15.0 format --check tools
tools/generate.py && git diff --exit-code
cargo fmt --manifest-path rust/Cargo.toml --check
cargo clippy --manifest-path rust/Cargo.toml --locked --all-targets
cargo test --manifest-path rust/Cargo.toml --locked
(cd kotlin && ./gradlew check) # ./gradlew spotlessApply fixes formatting
```

They need [uv](https://docs.astral.sh/uv/), Rust and a JDK 17.

The generator computes every value itself, in Python, and shares no code with the libraries under test.
It fixes the randomness of the encryptions, so the Rust test can produce the same ciphertexts.
Java's RSA and Tink cannot be given fixed randomness, so there the Kotlin test opens the committed ciphertexts, and opens again what it sealed itself.

## Licence

[Apache License 2.0](LICENSE), so that both the GPL-3.0 daemon and the Apache-2.0 app can use it.
[`words/generated.txt`](words/README.md) is by somebody else, under CC BY 3.0 US.
Do not copy code here from the daemon.
