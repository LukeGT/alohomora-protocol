package com.alohomora.protocol

import com.squareup.wire.Message
import com.squareup.wire.ProtoAdapter
import okio.ByteString
import okio.IOException
import okio.utf8Size

const val MAX_MESSAGE_BYTES = 256 * 1024

enum class RefusalReason {
    TOO_LARGE,

    /** Not a protobuf message of this type. */
    MALFORMED,

    /** The writer is newer than this side. */
    UNKNOWN_FIELD,
    MISSING,

    /** Unspecified, or unknown: the writer is then newer than this side. */
    ENUM,
    LENGTH,
    OVER_LIMIT,

    /** A field that is not repeated, or a oneof, is there more than once. */
    DUPLICATE,
    EMPTY,
}

/** A message was refused. [where] names a message type or field, never a value. */
class RefusedMessageException(
    val reason: RefusalReason,
    val where: String,
    cause: Throwable? = null,
) : Exception("$where: $reason", cause)

// These read a received message by the rules at the top of schema/alohomora.proto. There is one for each message that
// arrives as bytes of its own.

fun loadHostMessage(bytes: ByteString): HostMessage = load(HostMessage.ADAPTER, HOST_MESSAGE, bytes, HostMessage::check)

fun loadPhoneMessage(bytes: ByteString): PhoneMessage =
    load(PhoneMessage.ADAPTER, PHONE_MESSAGE, bytes, PhoneMessage::check)

fun loadApprovalRequest(bytes: ByteString): ApprovalRequest =
    load(ApprovalRequest.ADAPTER, APPROVAL_REQUEST, bytes, ApprovalRequest::check)

fun loadRegistration(bytes: ByteString): Registration =
    load(Registration.ADAPTER, REGISTRATION, bytes, Registration::check)

fun loadPairingOffer(bytes: ByteString): PairingOffer =
    load(PairingOffer.ADAPTER, PAIRING_OFFER, bytes, PairingOffer::check)

private fun <M : Message<M, *>> load(
    adapter: ProtoAdapter<M>,
    shape: Shape,
    bytes: ByteString,
    check: M.() -> Unit,
): M {
    val type = adapter.type?.simpleName.orEmpty()
    if (bytes.size > MAX_MESSAGE_BYTES) refuse(RefusalReason.TOO_LARGE, type)
    val message =
        try {
            adapter.decode(bytes)
        } catch (e: IOException) {
            throw RefusedMessageException(RefusalReason.MALFORMED, type, e)
        }
    shape.check(bytes, type)
    message.check()
    return message
}

// ---- The rules ----

internal fun refuse(
    reason: RefusalReason,
    where: String,
): Nothing = throw RefusedMessageException(reason, where)

/** Wire keeps an enum value that it does not know as an unknown field, so [specified] has to run before this. */
private fun Message<*, *>.knownFieldsOnly() {
    if (unknownFields.size != 0) refuse(RefusalReason.UNKNOWN_FIELD, javaClass.simpleName)
}

private fun <T : Any> required(
    value: T?,
    field: String,
): T = value ?: refuse(RefusalReason.MISSING, field)

private fun <E : Enum<E>> specified(
    value: E,
    unspecified: E,
    field: String,
) {
    if (value == unspecified) refuse(RefusalReason.ENUM, field)
}

private fun length(
    value: ByteString,
    field: String,
    vararg allowed: Int,
) {
    if (value.size !in allowed) refuse(RefusalReason.LENGTH, field)
}

private fun atMost(
    limit: Int,
    actual: Int,
    field: String,
) {
    if (actual > limit) refuse(RefusalReason.OVER_LIMIT, field)
}

private fun notEmpty(
    value: String?,
    field: String,
) {
    if (value == "") refuse(RefusalReason.EMPTY, field)
}

private fun notEmpty(
    value: List<*>,
    field: String,
) {
    if (value.isEmpty()) refuse(RefusalReason.EMPTY, field)
}

private fun path(
    value: ByteString?,
    field: String,
) = atMost(4096, value?.size ?: 0, field)

private fun name(
    value: String?,
    field: String,
) = atMost(256, value?.utf8Size()?.toInt() ?: 0, field)

private fun HostMessage.check() {
    knownFieldsOnly()
    val pairing = pair_commit ?: pair_reveal ?: pair_trial ?: pair_complete
    required(pending ?: settled ?: all_pending_sent ?: pairing, "HostMessage.body")
    pending?.check()
    settled?.check()
    pair_commit?.check()
    pair_reveal?.check()
    pair_trial?.check()
    pair_complete?.knownFieldsOnly()
    all_pending_sent?.knownFieldsOnly()
}

private fun PhoneMessage.check() {
    knownFieldsOnly()
    required(answer ?: received ?: pair_request ?: phone_hello ?: pair_cancel, "PhoneMessage.body")
    answer?.check()
    received?.check()
    pair_request?.check()
    phone_hello?.knownFieldsOnly()
    pair_cancel?.knownFieldsOnly()
}

private fun ApprovalRequest.check() {
    knownFieldsOnly()
    length(request_id, "ApprovalRequest.request_id", 32)
    required(requester, "ApprovalRequest.requester").check()
    length(answer_key, "ApprovalRequest.answer_key", 32)
    val decision = sudo ?: delete ?: create_collection ?: rename_collection
    val release =
        read ?: write ?: change_metadata ?: pair_device ?: rotate_master ?: rekey_host ?: confirm_pairing
            ?: set_backup_password
    required(decision ?: release, "ApprovalRequest.action")
    sudo?.check()
    delete?.check()
    create_collection?.check()
    rename_collection?.check()
    read?.check()
    write?.check()
    change_metadata?.check()
    pair_device?.check()
    rotate_master?.knownFieldsOnly()
    rekey_host?.knownFieldsOnly()
    confirm_pairing?.knownFieldsOnly()
    set_backup_password?.knownFieldsOnly()
}

private fun Requester.check() {
    specified(chain_end, ChainEnd.CHAIN_END_UNSPECIFIED, "Requester.chain_end")
    knownFieldsOnly()
    chain.forEach { it.check() }
}

private fun Process.check() {
    knownFieldsOnly()
    required(command_line, "Process.command_line").check()
    spoof?.knownFieldsOnly()
}

private fun Text.check() {
    knownFieldsOnly()
    atMost(16384, start.size, "Text.start")
    atMost(4096, end.size, "Text.end")
}

private fun Variable.check() {
    knownFieldsOnly()
    name(name, "Variable.name")
    required(value_, "Variable.value").check()
}

private fun Sudo.check() {
    specified(standard_input, Input.INPUT_UNSPECIFIED, "Sudo.standard_input")
    specified(operation, Operation.OPERATION_UNSPECIFIED, "Sudo.operation")
    knownFieldsOnly()
    argv.forEach { it.check() }
    path(working_directory, "Sudo.working_directory")
    path(input_path, "Sudo.input_path")
    path(shell, "Sudo.shell")
    path(resolved_command, "Sudo.resolved_command")
    name(target_user, "Sudo.target_user")
    name(terminal, "Sudo.terminal")
    name(target_group, "Sudo.target_group")
    atMost(64, preserved_environment.size, "Sudo.preserved_environment")
    preserved_environment.forEach { it.check() }
    path(command_target, "Sudo.command_target")
    atMost(32, changeable_files.size, "Sudo.changeable_files")
    changeable_files.forEach { path(it, "Sudo.changeable_files") }
    atMost(8, input_writers.size, "Sudo.input_writers")
    input_writers.forEach { it.check() }
    omitted_arguments?.check()
}

private fun OmittedArguments.check() {
    knownFieldsOnly()
    length(list_hash, "OmittedArguments.list_hash", 32)
}

private fun CreateCollection.check() {
    knownFieldsOnly()
    notEmpty(label, "CreateCollection.label")
}

private fun RenameCollection.check() {
    knownFieldsOnly()
    notEmpty(old_label, "RenameCollection.old_label")
    notEmpty(new_label, "RenameCollection.new_label")
}

private fun DeleteTargets.check() {
    knownFieldsOnly()
    notEmpty(targets, "DeleteTargets.targets")
    targets.forEach { it.check() }
}

private fun ReadSecrets.check() {
    knownFieldsOnly()
    notEmpty(targets, "ReadSecrets.targets")
    targets.forEach { it.check() }
}

private fun WriteSecret.check() {
    knownFieldsOnly()
    required(target, "WriteSecret.target").check()
}

private fun ChangeMetadata.check() {
    knownFieldsOnly()
    required(before, "ChangeMetadata.before").check()
    required(after, "ChangeMetadata.after").check()
}

private fun PairDevice.check() {
    knownFieldsOnly()
    length(device_id, "PairDevice.device_id", 32)
}

private fun Target.check() {
    specified(kind, TargetKind.TARGET_KIND_UNSPECIFIED, "Target.kind")
    knownFieldsOnly()
    notEmpty(collection, "Target.collection")
    notEmpty(label, "Target.label")
    attributes.forEach { it.knownFieldsOnly() }
}

private fun Pending.check() {
    knownFieldsOnly()
    val opened = required(sealed_master ?: challenge, "Pending.opens")
    length(opened, "Pending.opens", 256, 384)
    length(host_signature, "Pending.host_signature", 64)
}

private fun Settled.check() {
    specified(outcome, Outcome.OUTCOME_UNSPECIFIED, "Settled.outcome")
    knownFieldsOnly()
    length(request_hash, "Settled.request_hash", 32)
}

private fun Received.check() {
    specified(shown, Shown.SHOWN_UNSPECIFIED, "Received.shown")
    knownFieldsOnly()
    length(request_hash, "Received.request_hash", 32)
}

private fun Answer.check() {
    knownFieldsOnly()
    length(request_hash, "Answer.request_hash", 32)
    required(sealed_approval ?: deny, "Answer.answer")
    sealed_approval?.let { length(it, "Answer.sealed_approval", 81, 109, 367) }
    deny?.knownFieldsOnly()
}

private fun Registration.check() = knownFieldsOnly()

private fun PairingOffer.check() {
    knownFieldsOnly()
    length(host_pin, "PairingOffer.host_pin", 32)
    length(pairing_secret, "PairingOffer.pairing_secret", 32)
}

private fun PairCommit.check() {
    knownFieldsOnly()
    length(commitment, "PairCommit.commitment", 32)
}

private fun PairRequest.check() {
    knownFieldsOnly()
    length(phone_nonce, "PairRequest.phone_nonce", 32)
    length(proof, "PairRequest.proof", 32)
}

private fun PairReveal.check() {
    knownFieldsOnly()
    length(host_nonce, "PairReveal.host_nonce", 32)
}

private fun PairTrial.check() {
    knownFieldsOnly()
    required(pending, "PairTrial.pending").check()
    length(relay_token, "PairTrial.relay_token", 16)
    length(push_id, "PairTrial.push_id", 16)
}
