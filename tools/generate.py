#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = "==3.14.10"
# dependencies = ["cryptography==51.0.1", "grpcio-tools==1.86.1", "protobuf>=6.33,<8"]
# ///
"""Writes ../fixtures and ../vectors from ../schema.

Every value is computed here, apart from the Rust and Kotlin libraries that are tested against it. Where encryption
is random, the randomness is fixed, so that a run always writes the same files: that is only right for test data.
Every key is made from a public seed and must never be used for anything else.
"""

import base64
import hashlib
import hmac
import importlib
import itertools
import json
import math
import re
import shutil
import struct
import sys
import tempfile
import unicodedata
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import grpc_tools
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, utils
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from google.protobuf import json_format
from google.protobuf.descriptor import FieldDescriptor
from google.protobuf.message import Message
from grpc_tools import protoc

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "schema"
MAX_MESSAGE = 256 * 1024
FRAME_STEP = 1024


def compile_schema():
    """The Python classes of the schema, made in a directory that is gone afterwards."""
    with tempfile.TemporaryDirectory() as out:
        include = Path(grpc_tools.__file__).parent / "_proto"
        files = [str(path) for path in sorted(SCHEMA.glob("*.proto"))]
        if protoc.main(["protoc", f"-I{SCHEMA}", f"-I{include}", f"--python_out={out}", *files]) != 0:
            sys.exit("protoc failed")
        sys.path.insert(0, out)
        return importlib.import_module("alohomora_pb2"), importlib.import_module("rules_pb2")


pb, rules = compile_schema()

# ---- Primitives ----


def seeded(label: str, length: int = 32) -> bytes:
    """Bytes that look random and are the same on every run."""
    return hashlib.shake_256(b"alohomora-protocol test data: " + label.encode()).digest(length)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.digest(key, data, "sha256")


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    block, output, counter = b"", b"", 1
    while len(output) < length:
        block = hmac_sha256(prk, block + info + bytes([counter]))
        output, counter = output + block, counter + 1
    return output[:length]


def hkdf(ikm: bytes, info: bytes) -> bytes:
    return hkdf_expand(hmac_sha256(bytes(32), ikm), info, 32)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    blocks = (hashlib.new(hash_name, seed + struct.pack(">I", i)).digest() for i in range(length // 20 + 1))
    return b"".join(blocks)[:length]


def oaep(key: rsa.RSAPrivateKey, plaintext: bytes, seed: bytes, mgf_hash: str = "sha1") -> bytes:
    """RSAES-OAEP-ENCRYPT (RFC 8017, 7.1.1) with SHA-256, an empty label and the given seed."""
    numbers = key.public_key().public_numbers()
    size = key.key_size // 8
    data = sha256(b"") + bytes(size - len(plaintext) - 2 * 32 - 2) + b"\x01" + plaintext
    masked_data = xor(data, mgf1(seed, len(data), mgf_hash))
    masked_seed = xor(seed, mgf1(masked_data, len(seed), mgf_hash))
    encoded = int.from_bytes(b"\x00" + masked_seed + masked_data)
    return pow(encoded, numbers.e, numbers.n).to_bytes(size)


# Most candidates have a small factor, which is much quicker to find than Miller-Rabin is to run.
SMALL_FACTORS = math.prod(range(3, 2000, 2))


def is_probable_prime(n: int) -> bool:
    """Miller-Rabin with fixed bases, which is enough for numbers that nobody chose to fool it."""
    if math.gcd(n, SMALL_FACTORS) != 1:
        return False
    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    return all(
        pow(base, odd, n) == 1 or any(pow(base, odd << i, n) == n - 1 for i in range(twos))
        for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    )


def test_prime(label: str, bits: int) -> int:
    # The two top bits are set, so that the product of two such primes has twice as many bits.
    start = int.from_bytes(seeded(label, bits // 8)) | (3 << (bits - 2)) | 1
    return next(n for n in range(start, start + 2**20, 2) if (n - 1) % 65537 != 0 and is_probable_prime(n))


def rsa_test_key(label: str, bits: int) -> rsa.RSAPrivateKey:
    p, q = (test_prime(f"{label} {prime}", bits // 2) for prime in "pq")
    d = pow(65537, -1, (p - 1) * (q - 1))
    public = rsa.RSAPublicNumbers(65537, p * q)
    return rsa.RSAPrivateNumbers(
        p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q), public
    ).private_key()


def p256_test_key(label: str) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(seeded(label)), ec.SECP256R1())


def spki(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pkcs8(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def raw_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


KEM_SUITE = b"KEM" + struct.pack(">H", 0x0020)
HPKE_SUITE = b"HPKE" + struct.pack(">HHH", 0x0020, 0x0001, 0x0002)


def labeled_extract(suite: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt or bytes(32), b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label + info, length)


def hpke_seal(recipient: bytes, info: bytes, plaintext: bytes, ephemeral_ikm: bytes) -> bytes:
    """enc || ciphertext by RFC 9180 in base mode, with the ephemeral key that its DeriveKeyPair makes of the ikm."""
    ephemeral = X25519PrivateKey.from_private_bytes(
        labeled_expand(KEM_SUITE, labeled_extract(KEM_SUITE, b"", b"dkp_prk", ephemeral_ikm), b"sk", b"", 32)
    )
    enc = raw_public(ephemeral)
    shared = labeled_expand(
        KEM_SUITE,
        labeled_extract(KEM_SUITE, b"", b"eae_prk", ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient))),
        b"shared_secret",
        enc + recipient,
        32,
    )
    context = (
        b"\x00"
        + labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"")
        + labeled_extract(HPKE_SUITE, b"", b"info_hash", info)
    )
    secret = labeled_extract(HPKE_SUITE, shared, b"secret", b"")
    key = labeled_expand(HPKE_SUITE, secret, b"key", context, 32)
    nonce = labeled_expand(HPKE_SUITE, secret, b"base_nonce", context, 12)
    return enc + AESGCM(key).encrypt(nonce, plaintext, b"")


def deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    return compressor.compress(data) + compressor.flush()


# ---- The formulas of the specification ----

RELEASE, DECISION, NEW_PASSWORD = "RELEASE", "DECISION", "NEW_PASSWORD"
FIRST_BYTE = {RELEASE: b"\x01", DECISION: b"\x02", NEW_PASSWORD: b"\x03"}
PASSWORD_BYTES = 256


def request_hash(host_pin: bytes, device_id: bytes, request: bytes) -> bytes:
    return sha256(b"alohomora request" + host_pin + device_id + request)


def signed_text(hash_: bytes, opens: bytes) -> bytes:
    return b"alohomora request signature" + hash_ + sha256(opens)


def host_sign(key: ec.EllipticCurvePrivateKey, text: bytes) -> bytes:
    der = key.sign(text, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32) + s.to_bytes(32)


def approval_info(hash_: bytes) -> bytes:
    return b"alohomora approval" + hash_


def with_password(inner_blob: bytes, password: bytes) -> bytes:
    length = struct.pack(">H", len(password))
    return FIRST_BYTE[NEW_PASSWORD] + inner_blob + length + password + bytes(PASSWORD_BYTES - len(password))


def frame(message: bytes) -> bytes:
    content = struct.pack(">I", len(message)) + message
    return content + bytes(-len(content) % FRAME_STEP)


def encode(message: Message) -> bytes:
    return message.SerializeToString(deterministic=True)


# ---- The parties ----

HOST = p256_test_key("host key")
TRANSPORT = p256_test_key("transport key")
FINGERPRINT = {
    "rsa2048": rsa_test_key("fingerprint key 2048", 2048),
    "rsa3072": rsa_test_key("fingerprint key 3072", 3072),
}
HOST_PIN, PHONE_PIN = sha256(spki(HOST)), sha256(spki(TRANSPORT))
# Neither side can tell from the bytes that this is not a real one.
INNER_BLOB = seeded("inner_blob", 60)
# As somebody typed it: the host makes the canonical form.
PASSWORD = "  Made Up  words é for 1 test "


@dataclass(frozen=True)
class Approval:
    """One request to one phone, and all that belongs to it."""

    name: str
    request: Message
    answer_key: X25519PrivateKey
    kind: str
    key: str = "rsa2048"

    @property
    def request_bytes(self) -> bytes:
        return encode(self.request)

    @property
    def device_id(self) -> bytes:
        return sha256(spki(FINGERPRINT[self.key]))

    @property
    def hash(self) -> bytes:
        return request_hash(HOST_PIN, self.device_id, self.request_bytes)

    @property
    def payload(self) -> bytes:
        """What the phone returns: inner_blob or the nonce."""
        return seeded(f"{self.name} nonce") if self.kind == DECISION else INNER_BLOB

    @property
    def opened(self) -> bytes:
        """The plaintext for the fingerprint key."""
        if self.kind == DECISION:
            return FIRST_BYTE[DECISION] + self.payload + self.hash
        # Setting a password opens the same as any release.
        return FIRST_BYTE[RELEASE] + self.payload

    @property
    def oaep_seed(self) -> bytes:
        return seeded(f"{self.name} OAEP seed")

    @property
    def opens(self) -> bytes:
        return oaep(FINGERPRINT[self.key], self.opened, self.oaep_seed)

    @property
    def signature(self) -> bytes:
        return host_sign(HOST, signed_text(self.hash, self.opens))

    @property
    def ephemeral_ikm(self) -> bytes:
        return seeded(f"{self.name} HPKE ephemeral")

    @property
    def answer(self) -> bytes:
        """The plaintext of the answer."""
        if self.kind == NEW_PASSWORD:
            return with_password(self.payload, PASSWORD.encode())
        return FIRST_BYTE[self.kind] + self.payload

    @property
    def sealed(self) -> bytes:
        return hpke_seal(raw_public(self.answer_key), approval_info(self.hash), self.answer, self.ephemeral_ikm)

    def pending(self, **extra) -> Message:
        opens = {"challenge" if self.kind == DECISION else "sealed_master": self.opens}
        return pb.Pending(
            compressed_request=deflate(self.request_bytes),
            remaining_ms=3_540_000,
            host_signature=self.signature,
            **opens,
            **extra,
        )


def text(value: str | bytes, end: bytes = b"", omitted: int = 0) -> Message:
    return pb.Text(start=value.encode() if isinstance(value, str) else value, end=end, omitted_bytes=omitted)


REQUESTER = pb.Requester(
    uid=1000,
    username="alice",
    chain=[
        pb.Process(pid=4242, comm="sudo", command_line=text("sudo tee /etc/example.conf")),
        pb.Process(
            pid=4200,
            comm="bash",
            command_line=text("-bash"),
            spoof=pb.Spoof(real_executable=b"/home/alice/bin/bash", arguments_moved=True),
        ),
        pb.Process(pid=1, comm="systemd", command_line=text("/sbin/init")),
    ],
    chain_end=pb.ROOT,
)
ITEM = pb.Target(
    kind=pb.ITEM,
    collection="login",
    label="Example account",
    attributes=[pb.Attribute(key="server", value="example.com"), pb.Attribute(key="user", value="alice")],
)
RENAMED = pb.Target(kind=pb.ITEM, collection="login", label="Example account, “new” – 例")
COLLECTION = pb.Target(kind=pb.COLLECTION, collection="old things")


def approval(name: str, requester: Message = REQUESTER, key: str = "rsa2048", **action) -> Approval:
    answer_key = X25519PrivateKey.from_private_bytes(seeded(f"{name} answer key"))
    request = pb.ApprovalRequest(
        request_id=seeded(f"{name} request_id"),
        created_at_unix_ms=1_798_243_200_000,
        lifetime_ms=3_600_000,
        requester=requester,
        answer_key=raw_public(answer_key),
        **action,
    )
    field = request.DESCRIPTOR.fields_by_name[request.WhichOneof("action")]
    kind = DECISION if field.number < 20 else NEW_PASSWORD if field.name == "set_backup_password" else RELEASE
    return Approval(name, request, answer_key, kind, key)


def chain_ending(end: int) -> Message:
    # root, whose uid is the zero that protobuf does not send.
    process = pb.Process(pid=77, comm="cron", command_line=text(""))
    return pb.Requester(uid=0, username="root", chain=[process], chain_end=end)


def plain_sudo(operation: int, standard_input: int, *arguments: str) -> Message:
    argv = [text(argument) for argument in ("sudo", *arguments)]
    return pb.Sudo(
        argv=argv,
        working_directory=b"/",
        standard_input=standard_input,
        operation=operation,
        non_interactive="-n" in arguments,
    )


def more_arguments(files: int, first: int, last: int) -> Message:
    """`rm` with so many files that only the first and the last arguments are sent."""
    arguments = [b"sudo", b"rm", *(f"{i}.log".encode() for i in range(files))]
    omitted = arguments[first:-last]
    return pb.Sudo(
        argv=[text(argument) for argument in arguments[:first] + arguments[-last:]],
        working_directory=b"/home/alice",
        standard_input=pb.TERMINAL,
        resolved_command=b"/usr/bin/rm",
        target_user="root",
        operation=pb.RUN,
        omitted_arguments=pb.OmittedArguments(
            after=first,
            count=len(omitted),
            bytes=sum(map(len, omitted)),
            list_hash=sha256(b"".join(argument + bytes(1) for argument in arguments)),
        ),
    )


SUDO = approval(
    "sudo",
    sudo=pb.Sudo(
        argv=[text("sudo"), text("tee"), text(""), text(b"/etc/\xff\xfe example.conf")],
        working_directory=b"/home/alice",
        standard_input=pb.PIPE,
        resolved_command=b"/usr/bin/tee",
        target_user="root",
        terminal="/dev/pts/3",
        operation=pb.RUN,
        target_group="adm",
        preserved_environment=[pb.Variable(name="BASH_ENV", value=text("/home/alice/example.sh"))],
        command_target=b"/usr/lib/example/tee",
        changeable_files=[b"/home/alice/one", b"/home/alice/two"],
        input_writers=[pb.Process(pid=4243, comm="cat", command_line=text("cat example.txt"))],
    ),
)
READ = approval("read", read=pb.ReadSecrets(targets=[ITEM, RENAMED]))
CONFIRM_PAIRING = approval("confirm-pairing", confirm_pairing=pb.ConfirmPairing())
SET_BACKUP_PASSWORD = approval("set-backup-password", set_backup_password=pb.SetBackupPassword())

HOST_NONCE, PHONE_NONCE, PAIRING_SECRET = (seeded(x) for x in ("host_nonce", "phone_nonce", "pairing_secret"))
K_PROOF = hkdf(PAIRING_SECRET, b"alohomora pairing proof key")
COMMITMENT = sha256(b"alohomora pair commit" + HOST_NONCE)
REGISTRATION = pb.Registration(
    device_name="Example phone",
    model="Example Model 1",
    firebase_id="example-firebase-id",
    # Not real certificates: nothing here parses them.
    transport_chain=[b"transport leaf", b"transport root"],
    fingerprint_key_chain=[b"fingerprint leaf", b"fingerprint root"],
)
REGISTRATION_BYTES = encode(REGISTRATION)
PROOF_TEXT = b"".join(
    [b"alohomora pair proof", HOST_PIN, PHONE_PIN, COMMITMENT, PHONE_NONCE, sha256(REGISTRATION_BYTES)]
)
PROOF = hmac_sha256(K_PROOF, PROOF_TEXT)
CODE_HASH = sha256(
    b"".join([b"alohomora pair code", HOST_PIN, PHONE_PIN, sha256(REGISTRATION_BYTES), HOST_NONCE, PHONE_NONCE])
)
CODE = f"{int.from_bytes(CODE_HASH[:8]) % 1_000_000:06d}"
OFFER = pb.PairingOffer(relay="relay.example.com", host_pin=HOST_PIN, pairing_secret=PAIRING_SECRET)

APPROVALS = [
    SUDO,
    approval(
        "sudo-shell-from-file",
        requester=chain_ending(pb.PARENT_EXITED),
        sudo=pb.Sudo(
            argv=[text("sudo"), text("-s"), text(b"A" * 12288, b"Z" * 4096, 1000)],
            working_directory=b"/",
            standard_input=pb.FILE,
            input_path=b"/tmp/example input",
            shell=b"/bin/sh",
            grace_seconds=300,
            operation=pb.SHELL,
        ),
    ),
    approval(
        "sudo-terminal",
        requester=chain_ending(pb.CYCLE),
        key="rsa3072",
        sudo=plain_sudo(pb.LOGIN, pb.TERMINAL, "-i"),
    ),
    approval(
        "sudo-empty-input",
        requester=chain_ending(pb.DEPTH_LIMIT),
        sudo=plain_sudo(pb.LIST, pb.EMPTY, "-l"),
    ),
    approval("sudo-other-input", sudo=plain_sudo(pb.VALIDATE, pb.OTHER, "-v")),
    approval("sudo-non-interactive", sudo=plain_sudo(pb.RUN, pb.EMPTY, "-n", "true")),
    approval("sudo-edit", sudo=plain_sudo(pb.EDIT, pb.TERMINAL, "-e", "/etc/example.conf")),
    approval(
        "sudo-more-files",
        sudo=pb.Sudo(
            argv=[text("sudo"), text("rm"), *(text(f"{i}.log") for i in range(200))],
            working_directory=b"/home/alice",
            standard_input=pb.TERMINAL,
            resolved_command=b"/usr/bin/rm",
            target_user="root",
            operation=pb.RUN,
            changeable_files=[f"/home/alice/{i}.log".encode() for i in range(32)],
            omitted_changeable_files=168,
        ),
    ),
    approval("sudo-more-arguments", sudo=more_arguments(5000, 3, 2)),
    approval("sudo-unknown", sudo=plain_sudo(pb.OPERATION_UNKNOWN, pb.TERMINAL, "--example-option")),
    approval(
        "sudo-at-every-limit",
        sudo=pb.Sudo(
            argv=[text(b"a" * 16384), text(b"a" * 12288, b"z" * 4096, 2**32 - 1)],
            working_directory=b"/" * 4096,
            standard_input=pb.FILE,
            input_path=b"/" * 4096,
            shell=b"/" * 4096,
            resolved_command=b"/" * 4096,
            target_user="u" * 256,
            terminal="t" * 256,
            operation=pb.SHELL,
            # 256 bytes in 128 characters: bytes are what counts.
            target_group="é" * 128,
            preserved_environment=[pb.Variable(name="N" * 256, value=text("v"))] * 64,
            command_target=b"/" * 4096,
            changeable_files=[b"/" * 4096, *([b"/f"] * 31)],
            omitted_changeable_files=2**32 - 1,
            omitted_arguments=pb.OmittedArguments(
                after=1, count=2**32 - 1, bytes=2**64 - 1, list_hash=seeded("argument list")
            ),
            input_writers=[pb.Process(pid=2**32 - 1, comm="cat", command_line=text("cat"))] * 8,
        ),
    ),
    approval("delete", delete=pb.DeleteTargets(targets=[ITEM, COLLECTION])),
    approval("create-collection", create_collection=pb.CreateCollection(label="work")),
    approval("rename-collection", rename_collection=pb.RenameCollection(old_label="work", new_label="old work")),
    READ,
    approval("write", key="rsa3072", write=pb.WriteSecret(target=ITEM, replaces=True)),
    approval("change-metadata", change_metadata=pb.ChangeMetadata(before=ITEM, after=RENAMED)),
    approval(
        "pair-device",
        pair_device=pb.PairDevice(
            name="Example phone",
            model="Example Model 1",
            device_id=sha256(spki(FINGERPRINT["rsa3072"])),
            code=CODE,
            replaces="Old phone",
            warnings=["The boot loader is unlocked", "The security patch is old"],
        ),
    ),
    approval("rotate-master", rotate_master=pb.RotateMaster(removed_devices=["Old phone", "Older phone"])),
    approval("rekey-host", rekey_host=pb.RekeyHost()),
    CONFIRM_PAIRING,
    SET_BACKUP_PASSWORD,
]


def answer(source: Approval) -> Message:
    return pb.PhoneMessage(answer=pb.Answer(request_hash=source.hash, sealed_approval=source.sealed))


def received(shown: int) -> Message:
    return pb.PhoneMessage(received=pb.Received(request_hash=SUDO.hash, shown=shown))


def settled(outcome: int, answered_by: str = "Example phone", *, by_another_device: bool = False) -> Message:
    return pb.HostMessage(
        settled=pb.Settled(
            request_hash=SUDO.hash, outcome=outcome, answered_by=answered_by, by_another_device=by_another_device
        )
    )


def fixtures() -> Iterator[tuple[str, Message]]:
    yield from ((source.name, source.request) for source in APPROVALS)
    yield "pairing-offer", OFFER
    yield "registration", REGISTRATION

    yield "pending-decision", pb.HostMessage(pending=SUDO.pending())
    yield "pending-release", pb.HostMessage(pending=READ.pending(remind=True))
    for name, value in pb.Outcome.items()[1:]:
        yield (
            f"settled-{name.lower().replace('_', '-')}",
            settled(value, "" if value == pb.PASSWORD_CHOSEN else "Example phone"),
        )
    yield "settled-by-another-device", settled(pb.APPROVED, by_another_device=True)
    yield "all-pending-sent", pb.HostMessage(all_pending_sent=pb.AllPendingSent())
    yield "pair-commit", pb.HostMessage(pair_commit=pb.PairCommit(commitment=COMMITMENT))
    yield (
        "pair-reveal",
        pb.HostMessage(pair_reveal=pb.PairReveal(host_nonce=HOST_NONCE, host_name="example-host")),
    )
    for name, source in (("pair-trial", CONFIRM_PAIRING), ("pair-trial-of-the-first-phone", SET_BACKUP_PASSWORD)):
        trial = pb.PairTrial(
            pending=source.pending(),
            relay_token=seeded("relay_token", 16),
            push_id=seeded("push_id", 16),
        )
        yield name, pb.HostMessage(pair_trial=trial)
    yield "pair-complete", pb.HostMessage(pair_complete=pb.PairComplete())

    yield "answer-decision", answer(SUDO)
    yield "answer-release", answer(READ)
    yield "answer-with-a-password", answer(SET_BACKUP_PASSWORD)
    yield "deny", pb.PhoneMessage(answer=pb.Answer(request_hash=SUDO.hash, deny=pb.Deny()))
    for name, value in pb.Shown.items()[1:]:
        yield f"received-{name.lower().replace('_', '-')}", received(value)
    pair_request = pb.PairRequest(registration=REGISTRATION_BYTES, phone_nonce=PHONE_NONCE, proof=PROOF)
    yield "pair-request", pb.PhoneMessage(pair_request=pair_request)
    yield "phone-hello", pb.PhoneMessage(phone_hello=pb.PhoneHello(firebase_id="example-firebase-id"))
    yield "pair-cancel", pb.PhoneMessage(pair_cancel=pb.PairCancel())


# ---- Messages that must be refused ----


def messages_in(message: Message, path: str = "") -> Iterator[tuple[str, Message]]:
    """The message and every message inside it, with their paths. Those of one repeated field share a path."""
    yield path or message.DESCRIPTOR.name, message
    for field, value in message.ListFields():
        if field.type == FieldDescriptor.TYPE_MESSAGE:
            for child in value if field.is_repeated else [value]:
                yield from messages_in(child, f"{path or message.DESCRIPTOR.name}.{field.name}")


UNKNOWN_FIELD = b"\xf8\x7f\x01"  # field 2047, a varint


def broken(message: Message) -> Iterator[tuple[str, str, Message]]:
    """Every way to break one rule once in this message itself: what was done, the reason to expect, the result."""

    def changed(change: Callable[[Message], object]) -> Message:
        copy = type(message)()
        copy.CopyFrom(message)
        change(copy)
        return copy

    yield "with unknown field", "UNKNOWN_FIELD", changed(lambda m: m.MergeFromString(UNKNOWN_FIELD))
    for oneof in message.DESCRIPTOR.oneofs:
        if message.WhichOneof(oneof.name) and not oneof.name.startswith("_"):
            yield (
                f"without {oneof.name}",
                "MISSING",
                changed(lambda m, name=oneof.name: m.ClearField(m.WhichOneof(name))),
            )
    for field in message.DESCRIPTOR.fields:
        name = field.name
        max_bytes, max_count = (field.GetOptions().Extensions[x] for x in (rules.max_bytes, rules.max_count))
        if max_bytes:
            value = b"/" * (max_bytes + 1) if field.type == FieldDescriptor.TYPE_BYTES else "x" * (max_bytes + 1)
            merged = type(message)(**{name: [value] if field.is_repeated else value})
            yield f"with {name} of {max_bytes + 1} bytes", "OVER_LIMIT", changed(lambda m, x=merged: m.MergeFrom(x))
        if max_count and getattr(message, name):
            merged = type(message)(**{name: [getattr(message, name)[0]] * max_count})
            yield f"with more than {max_count} {name}", "OVER_LIMIT", changed(lambda m, x=merged: m.MergeFrom(x))
        if field.is_repeated:
            if field.GetOptions().Extensions[rules.not_empty]:
                yield f"without {name}", "EMPTY", changed(lambda m, name=name: m.ClearField(name))
            continue
        if field.type == FieldDescriptor.TYPE_MESSAGE and not field.containing_oneof:
            yield f"without {name}", "MISSING", changed(lambda m, name=name: m.ClearField(name))
        if field.type == FieldDescriptor.TYPE_ENUM:
            yield f"without {name}", "ENUM", changed(lambda m, name=name: m.ClearField(name))
            yield f"with unknown {name}", "ENUM", changed(lambda m, name=name: setattr(m, name, 99))
        if field.GetOptions().Extensions[rules.not_empty]:
            yield f"with empty {name}", "EMPTY", changed(lambda m, name=name: setattr(m, name, ""))
        lengths = field.GetOptions().Extensions[rules.length]
        if lengths and (not field.containing_oneof or message.HasField(name)):
            for wrong in sorted({0, *(n + d for n in lengths for d in (-1, 1))}):
                yield (
                    f"with {name} of {wrong} bytes",
                    "LENGTH",
                    changed(lambda m, name=name, wrong=wrong: setattr(m, name, bytes(wrong))),
                )


def refused_messages(all_fixtures: list[tuple[str, Message]]) -> Iterator[dict[str, str]]:
    """Each rule broken once, on every path in the schema that leads to it."""
    seen: set[str] = set()
    for _, root in all_fixtures:
        for path, part in messages_in(root):
            cases = [
                *((what, reason, encode(replace(root, part, whole))) for what, reason, whole in broken(part)),
                *((what, reason, encode_with(root, part, *how)) for what, reason, *how in broken_bytes(part)),
            ]
            for what, reason, encoded in cases:
                name = f"{path} {what}"
                if name in seen:
                    continue
                seen.add(name)
                yield {
                    "name": name,
                    "type": root.DESCRIPTOR.name,
                    "compressed": deflate(encoded).hex(),
                    "reason": reason,
                }
    denial = pb.PhoneMessage(answer=pb.Answer(request_hash=SUDO.hash, deny=pb.Deny()))
    yield {
        "name": "PhoneMessage.answer.deny with the retired block",
        "type": "PhoneMessage",
        "compressed": deflate(encode_with(denial, denial.answer.deny, b"\x08\x01", None)).hex(),
        "reason": "UNKNOWN_FIELD",
    }
    yield {
        "name": "Registration cut short",
        "type": "Registration",
        "compressed": deflate(REGISTRATION_BYTES[:-1]).hex(),
        "reason": "MALFORMED",
    }


def replace(root: Message, part: Message, replacement: Message) -> Message:
    """A copy of root with replacement in the place of part, which is the root or inside it."""
    if part is root:
        return replacement
    original = part.__class__()
    original.CopyFrom(part)
    part.CopyFrom(replacement)
    result = type(root)()
    result.CopyFrom(root)
    part.CopyFrom(original)
    return result


def varint(value: int) -> bytes:
    return (bytes([value & 0x7F | 0x80]) + varint(value >> 7)) if value > 0x7F else bytes([value])


def length_delimited(number: int, value: bytes) -> bytes:
    return varint(number << 3 | 2) + varint(len(value)) + value


def only(message: Message, name: str) -> bytes:
    """One field of the message, serialised by itself."""
    copy = type(message)()
    copy.CopyFrom(message)
    for field, _ in message.ListFields():
        if field.name != name:
            copy.ClearField(field.name)
    return encode(copy)


def encode_with(message: Message, part: Message, extra: bytes, leave_out: str | None) -> bytes:
    """The message with extra bytes in the part, and one field left out of the part: what no library would write."""
    encoded = b""
    for field, value in message.ListFields():
        if message is part and field.name == leave_out:
            continue
        if field.type == FieldDescriptor.TYPE_MESSAGE:
            for child in value if field.is_repeated else [value]:
                encoded += length_delimited(field.number, encode_with(child, part, extra, leave_out))
        else:
            encoded += only(message, field.name)
    return encoded + (extra if message is part else b"")


def broken_bytes(message: Message) -> Iterator[tuple[str, str, bytes, str | None]]:
    """As broken, for what a message object cannot hold: the extra bytes, and the field that they stand in for."""
    group = varint(2047 << 3 | 3) + varint(2047 << 3 | 4)
    yield "with unknown group", "UNKNOWN_FIELD", group, None
    for field, _ in message.ListFields():
        if not field.is_repeated:
            yield f"with {field.name} twice", "DUPLICATE", only(message, field.name), None
    for field in message.DESCRIPTOR.fields:
        if field.type == FieldDescriptor.TYPE_STRING:
            # The start of a character of four bytes. Its replacement has three too, so the length does not show it.
            cut = length_delimited(field.number, b"\xf0\x9f\x98")
            yield f"with {field.name} not UTF-8", "MALFORMED", cut, field.name
    for oneof in message.DESCRIPTOR.oneofs:
        if (first := message.WhichOneof(oneof.name)) and not oneof.name.startswith("_"):
            names = [field.name for field in oneof.fields]
            second = oneof.fields[(names.index(first) + 1) % len(names)]
            yield f"with {first} and {second.name}", "DUPLICATE", length_delimited(second.number, b""), None


# ---- Vectors ----


def key_vectors() -> dict[str, object]:
    def pair(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> dict[str, str]:
        return {"privatePkcs8": pkcs8(key).hex(), "publicSpki": spki(key).hex(), "pin": sha256(spki(key)).hex()}

    return {
        "host": pair(HOST),
        "transport": pair(TRANSPORT),
        "fingerprint": {name: pair(key) for name, key in FINGERPRINT.items()},
    }


def approval_vector(source: Approval) -> dict[str, str]:
    """One request from serialised message to sealed approval, with every step between."""
    return {
        "name": source.name,
        "kind": source.kind,
        "fingerprintKey": source.key,
        "hostPin": HOST_PIN.hex(),
        "deviceId": source.device_id.hex(),
        "requestBytes": source.request_bytes.hex(),
        "compressedRequest": deflate(source.request_bytes).hex(),
        "requestHash": source.hash.hex(),
        "opened": source.opened.hex(),
        "oaepSeed": source.oaep_seed.hex(),
        "opens": source.opens.hex(),
        "signedText": signed_text(source.hash, source.opens).hex(),
        "hostSignature": source.signature.hex(),
        "returned": source.payload.hex(),
        "answer": source.answer.hex(),
        "answerPrivateKey": source.answer_key.private_bytes_raw().hex(),
        "ephemeralIkm": source.ephemeral_ikm.hex(),
        "sealedApproval": source.sealed.hex(),
    }


def flip(data: bytes, index: int) -> bytes:
    return data[:index] + bytes([data[index] ^ 1]) + data[index + 1 :]


def refused_opened() -> Iterator[dict[str, str]]:
    """What the phone must not return anything for (spec 4.2), as the plaintext that the fingerprint key gives."""

    def case(name: str, expected: Approval, opened: bytes) -> dict[str, str]:
        hash_ = expected.hash.hex()
        return {"name": name, "expectedKind": expected.kind, "requestHash": hash_, "opened": opened.hex()}

    yield case("sealed_master for a decision", SUDO, READ.opened)
    yield case("challenge for a release", READ, SUDO.opened)
    yield case("challenge of another request", SUDO, APPROVALS[1].opened)
    yield case("challenge with one bit of the hash changed", SUDO, flip(SUDO.opened, 64))
    for source in (SUDO, READ):
        for first in (0, 3, 0xFF, *(FIRST_BYTE[RELEASE if source is SUDO else DECISION])):
            yield case(f"{source.name} with first byte {first}", source, bytes([first]) + source.opened[1:])
        yield case(f"{source.name} empty", source, b"")
        yield case(f"{source.name} one byte short", source, source.opened[:-1])
        yield case(f"{source.name} one byte long", source, source.opened + b"\x00")


def refused_oaep() -> Iterator[dict[str, str]]:
    seed = seeded("refused OAEP seed")
    for name, key in FINGERPRINT.items():
        sealed = oaep(key, SUDO.opened, seed, mgf_hash="sha256")
        yield {"name": f"MGF1 with SHA-256, {name}", "fingerprintKey": name, "opens": sealed.hex()}


def refused_signatures() -> Iterator[dict[str, str]]:
    def case(name: str, hash_: bytes, opens: bytes, signature: bytes) -> dict[str, str]:
        return {"name": name, "requestHash": hash_.hex(), "opens": opens.hex(), "hostSignature": signature.hex()}

    other_key = pb.ApprovalRequest()
    other_key.CopyFrom(SUDO.request)
    other_key.answer_key = READ.request.answer_key
    other_hash = request_hash(HOST_PIN, SUDO.device_id, encode(other_key))
    text_ = signed_text(SUDO.hash, SUDO.opens)
    yield case("another answer_key", other_hash, SUDO.opens, SUDO.signature)
    yield case("another opens", SUDO.hash, READ.opens, SUDO.signature)
    yield case("one bit changed", SUDO.hash, SUDO.opens, flip(SUDO.signature, 63))
    yield case("signed by another key", SUDO.hash, SUDO.opens, host_sign(TRANSPORT, text_))
    unlabelled = host_sign(HOST, text_.removeprefix(b"alohomora request signature"))
    yield case("signed without the label", SUDO.hash, SUDO.opens, unlabelled)


def refused_approvals() -> Iterator[dict[str, str]]:
    """What the host must refuse as the answer to SUDO, a decision, or READ, a release (spec 6.5 steps 3 and 4)."""

    def case(name: str, target: Approval, sealed: bytes) -> dict[str, str]:
        return {
            "name": name,
            "expectedKind": target.kind,
            "requestHash": target.hash.hex(),
            "answerPrivateKey": target.answer_key.private_bytes_raw().hex(),
            "sealedApproval": sealed.hex(),
        }

    def sealed_for(target: Approval, plaintext: bytes, hash_: bytes | None = None) -> bytes:
        info = approval_info(hash_ or target.hash)
        return hpke_seal(raw_public(target.answer_key), info, plaintext, target.ephemeral_ikm)

    release, decision = FIRST_BYTE[RELEASE] + INNER_BLOB, FIRST_BYTE[DECISION] + SUDO.payload
    yield case("inner_blob for a decision", SUDO, sealed_for(SUDO, release))
    yield case("nonce for a release", READ, sealed_for(READ, decision))
    yield case("sealed to another request's key", SUDO, APPROVALS[3].sealed)
    yield case("sealed with another request's hash", SUDO, sealed_for(SUDO, decision, APPROVALS[3].hash))
    yield case("nonce with the wrong first byte", SUDO, sealed_for(SUDO, b"\x01" + SUDO.payload))
    yield case("inner_blob with the wrong first byte", READ, sealed_for(READ, b"\x02" + INNER_BLOB))
    yield case("nonce one byte short", SUDO, sealed_for(SUDO, decision[:-1]))
    yield case("inner_blob one byte long", READ, sealed_for(READ, release + b"\x00"))
    yield case("one bit changed", SUDO, flip(SUDO.sealed, 80))

    new, password = SET_BACKUP_PASSWORD, SET_BACKUP_PASSWORD.answer
    yield case("inner_blob without a password", new, sealed_for(new, release))
    yield case("a password for a release", READ, sealed_for(READ, password))
    yield case("a password for a decision", SUDO, sealed_for(SUDO, password))
    yield case("a password with the wrong first byte", new, sealed_for(new, b"\x01" + password[1:]))
    yield case("a password one byte short", new, sealed_for(new, password[:-1]))
    yield case("a password one byte long", new, sealed_for(new, password + b"\x00"))
    yield case("a password with filler that is not zero", new, sealed_for(new, flip(password, 318)))
    longer = password[:61] + struct.pack(">H", PASSWORD_BYTES + 1) + password[63:]
    yield case("a password longer than its field", new, sealed_for(new, longer))
    invalid = password[:63] + b"\xff" + password[64:]
    yield case("a password that is not UTF-8", new, sealed_for(new, invalid))


# ---- The backup password (spec 5.6) ----

WHITE_SPACE = "\t\n\v\f\r \x85\xa0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + "\u2028\u2029\u202f\u205f\u3000"
WORDS = {path.stem: path.read_text().splitlines() for path in (ROOT / "words").glob("*.txt")}
SPACE, DIGIT, LETTER, OTHER = "space", "digit", "letter", "other"


INVISIBLE = (
    (0xAD, 0xAD),
    (0x34F, 0x34F),
    (0x61C, 0x61C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def canonical_password(typed: str) -> str:
    spaced = " ".join(re.split(f"[{WHITE_SPACE}]+", typed)).strip(" ")
    return unicodedata.normalize("NFC", "".join(character.lower() for character in spaced))


def is_typable(typed: str) -> bool:
    return not any(
        unicodedata.category(character) == "Cc" or any(first <= ord(character) <= last for first, last in INVISIBLE)
        for character in canonical_password(typed)
    )


def character_kind(character: str) -> str:
    if character == " ":
        return SPACE
    if character in "0123456789":
        return DIGIT
    return LETTER if character in "abcdefghijklmnopqrstuvwxyz'" or ord(character) >= 0x80 else OTHER


def is_step(run: str, kind: str) -> bool:
    around = 10 if kind == DIGIT else 0x110000
    steps = {(ord(b) - ord(a)) % around for a, b in itertools.pairwise(run)}
    return len(steps) == 1 and steps <= {0, 1, around - 1}


def password_bits(typed: str) -> int:
    if not is_typable(typed):
        return 0
    runs = [(kind, "".join(run)) for kind, run in itertools.groupby(canonical_password(typed), character_kind)]
    letters = [run for kind, run in runs if kind == LETTER]
    of_rows = {
        word
        for at in range(len(letters) - 2)
        if any(f" {' '.join(letters[at : at + 3])} " in f" {row} " for row in WORDS["rows"])
        for word in letters[at : at + 3]
    }
    others = {character for kind, run in runs if kind == OTHER for character in run}
    # Each part once, with what it is worth.
    worth: dict[str, int] = {}
    for kind, run in runs:
        if kind not in (LETTER, DIGIT) or run in of_rows:
            continue
        unit = re.fullmatch(r"(.+?)\1*", run)[1]
        if is_step(run, kind) or is_step(unit, kind) or unit in WORDS["worthless"]:
            continue
        worth[unit] = 2 * len(unit) if kind == DIGIT else min(4 * len(unit), 3 if unit in WORDS["common"] else 11)
    return sum(worth.values()) + min(3 * len(others), 15)


def password_vectors() -> list[dict[str, object]]:
    typed = [
        "",
        "   ",
        "lamp",
        "extraordinarily",
        "ab",
        "x",
        # Digits are part of a birthday, whatever the length.
        "1984",
        "120384",
        "12031984",
        "31415926535897932384",
        "lamp1984",
        "lamp 1984",
        "1984 1984",
        "19 84",
        # What is there twice counts once.
        "lamp lamp lamp",
        "Lamp lamp LAMP",
        "lamp!!!!",
        "lamp!?!?",
        "lamp-river-cloud",
        "lampRiverCloud",
        "don't",
        "password",
        "Password1!",
        "my lamp is on the table",
        "one two three four five six seven",
        "lamp one two river",
        "lamp one two three river",
        "lamp monday-tuesday-wednesday",
        "a b c d e f g h",
        # Rows and repetitions.
        "aaa bbb ccc ddd eee fff",
        "ab cd ef gh ij kl mn op qr",
        "abc",
        "cba",
        "1" * 33,
        "0123456789" * 3,
        "7890123",
        "987",
        "19841984",
        "lamplamp lamp",
        "abababab",
        "!@#$%^&*()_+-=[]{}",
        "mary had a little lamb its fleece was white as snow",
        "Twinkle, twinkle, little star, how I wonder what you are!",
        # Six different words, and one less.
        "lamp river cloud basket window pencil",
        "lamp river cloud basket window",
        "lamp river cloud basket window 1984",
        "lamp river cloud basket window lamp",
        "x7Kp9vQ2mLr4TzB8nW3s",
        # The same password, typed in other ways.
        "  Lamp\tRIVER\u00a0cloud\u3000basket\nwindow   pencil ",
        "\u00c9t\u00e9",
        "e\u0301te\u0301",
        "\u0130",
        "\u6751\u6c34",
        "\U0001f600\U0001f600",
        "lamp\u0007river",
        "lamp\u200briver",
        "lamp river cloud basket window pen\u00adcil",
        "lamp river cloud basket window pencil\ufeff",
        "\u03a3\u039f\u03a3",
    ]
    return [
        {
            "typed": text,
            "canonical": canonical_password(text),
            "isTypable": is_typable(text),
            "bits": password_bits(text),
        }
        for text in typed
    ]


def check_words() -> None:
    """The app draws again if the rule refuses six words, which must be rare."""
    if sum(password_bits(word) < 11 for word in WORDS["generated"]) > 10:
        sys.exit("too many of the generated words count for less than a word")


def frame_vectors() -> dict[str, object]:
    def message(length: int) -> bytes:
        return (bytes(range(1, 252)) * (length // 251 + 1))[:length]

    good = frame(message(100))
    refused = {
        "empty": b"",
        "without a whole length": bytes(3),
        "length past the end": struct.pack(">I", FRAME_STEP - 3) + good[4:],
        "greatest length": b"\xff" * 4 + good[4:],
        "size not a multiple of 1024": good[:-1],
        "filler not zero at the end": flip(good, FRAME_STEP - 1),
        "filler not zero after the message": flip(good, 104),
    }
    return {
        "accepted": [
            {"message": message(n).hex(), "frame": frame(message(n)).hex()}
            for n in (1, 100, 1019, 1020, 1021, 2043, 2044, 2045)
        ],
        "refused": [{"name": name, "frame": data.hex()} for name, data in refused.items()],
    }


def pairing_vector() -> dict[str, str]:
    offer = encode(OFFER)
    fragment = base64.urlsafe_b64encode(offer).rstrip(b"=").decode()
    return {
        "offer": offer.hex(),
        "link": f"https://link.example.com/pair#{fragment}",
        "relay": OFFER.relay,
        "hostPin": HOST_PIN.hex(),
        "pairingSecret": PAIRING_SECRET.hex(),
        "proofKey": K_PROOF.hex(),
        "attestationChallenge": hkdf(PAIRING_SECRET, b"alohomora pairing attestation").hex(),
        "pairToken": hkdf(PAIRING_SECRET, b"alohomora pairing relay token")[:16].hex(),
        "phonePin": PHONE_PIN.hex(),
        "hostNonce": HOST_NONCE.hex(),
        "commitment": COMMITMENT.hex(),
        "registration": REGISTRATION_BYTES.hex(),
        "phoneNonce": PHONE_NONCE.hex(),
        "proof": PROOF.hex(),
        "code": CODE,
    }


def check_rfc9180() -> None:
    """The derivation of the ephemeral key against RFC 9180, A.1.1. The tests cover the rest with their libraries."""
    ikm = bytes.fromhex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234")
    derived = labeled_expand(KEM_SUITE, labeled_extract(KEM_SUITE, b"", b"dkp_prk", ikm), b"sk", b"", 32)
    expected = "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736"
    if derived.hex() != expected:
        sys.exit("DeriveKeyPair does not match RFC 9180")


def check_coverage(all_fixtures: list[tuple[str, Message]]) -> None:
    """Every field and enum value of the schema has to be in some fixture, and every repeated field twice in one."""
    used = {
        (part.DESCRIPTOR.name, field.name)
        for _, root in all_fixtures
        for _, part in messages_in(root)
        for field, value in part.ListFields()
        if not field.is_repeated or len(value) > 1
    }
    for name, descriptor in pb.DESCRIPTOR.message_types_by_name.items():
        for field in descriptor.fields:
            if (name, field.name) not in used:
                sys.exit(f"No fixture has enough of {name}.{field.name}")
    values = {
        (field.enum_type.name, getattr(part, field.name))
        for _, root in all_fixtures
        for _, part in messages_in(root)
        for field in part.DESCRIPTOR.fields
        if field.type == FieldDescriptor.TYPE_ENUM
    }
    for name, enum in pb.DESCRIPTOR.enum_types_by_name.items():
        for value in enum.values:
            if value.number != 0 and (name, value.number) not in values:
                sys.exit(f"No fixture has {name}.{value.name}")


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    check_rfc9180()
    check_words()
    all_fixtures = list(fixtures())
    check_coverage(all_fixtures)

    for directory in ("fixtures", "vectors"):
        shutil.rmtree(ROOT / directory, ignore_errors=True)
        (ROOT / directory).mkdir()
    for name, message in all_fixtures:
        directory = ROOT / "fixtures" / message.DESCRIPTOR.name
        directory.mkdir(exist_ok=True)
        write_json(directory / f"{name}.json", json_format.MessageToDict(message))
        (directory / f"{name}.binpb").write_bytes(encode(message))

    vectors = ROOT / "vectors"
    write_json(vectors / "keys.json", key_vectors())
    write_json(vectors / "approvals.json", [approval_vector(source) for source in APPROVALS])
    write_json(
        vectors / "refused.json",
        {
            "opened": list(refused_opened()),
            "oaep": list(refused_oaep()),
            "signatures": list(refused_signatures()),
            "approvals": list(refused_approvals()),
        },
    )
    write_json(vectors / "refused-messages.json", list(refused_messages(all_fixtures)))
    write_json(vectors / "frames.json", frame_vectors())
    write_json(vectors / "pairing.json", pairing_vector())
    write_json(vectors / "backup-password.json", password_vectors())


if __name__ == "__main__":
    main()
