use std::{collections::HashSet, sync::LazyLock};

use prost::{
    encoding::{decode_key, decode_varint, skip_field, DecodeContext, WireType},
    DecodeError, Message, Name,
};
use prost_reflect::{
    DescriptorPool, DynamicMessage, ExtensionDescriptor, FieldDescriptor, Kind, MessageDescriptor, OneofDescriptor,
    ReflectMessage, Value,
};

pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

/// Why a message was refused. It names the message type and field, and never holds a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoadError {
    #[error("the message has {0} bytes, more than {MAX_MESSAGE_BYTES}")]
    TooLarge(usize),
    #[error("not a protobuf message of this type: {0}")]
    Malformed(#[from] DecodeError),
    /// The writer is newer than this side.
    #[error("{message} has the unknown field {number}")]
    UnknownField { message: String, number: u32 },
    /// A field that is not repeated, or a oneof.
    #[error("{0} is there more than once")]
    Duplicate(String),
    #[error("{0} is empty")]
    Empty(String),
    #[error("{0} is missing")]
    Missing(String),
    /// If it is not zero, the writer is newer than this side.
    #[error("{field} has the unknown or unspecified value {value}")]
    Enum { field: String, value: i32 },
    #[error("{field} has {actual} bytes")]
    Length { field: String, actual: usize },
    #[error("{field} has {actual} bytes or elements, more than {limit}")]
    OverLimit { field: String, actual: usize, limit: u32 },
}

/// Reads a received message by the rules at the top of `schema/alohomora.proto`.
pub fn load<M: Message + Name + Default>(bytes: &[u8]) -> Result<M, LoadError> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(LoadError::TooLarge(bytes.len()));
    }
    let descriptor = SCHEMA
        .pool
        .get_message_by_name(&M::full_name())
        .expect("every generated type is in the schema it was generated from");
    // prost drops unknown fields silently, so they are looked for in a dynamic message, which keeps them.
    let message = DynamicMessage::decode(descriptor.clone(), bytes)?;
    check_once(bytes, &descriptor)?;
    check(&message)?;
    Ok(M::decode(bytes)?)
}

struct Schema {
    pool: DescriptorPool,
    length: ExtensionDescriptor,
    max_bytes: ExtensionDescriptor,
    max_count: ExtensionDescriptor,
    not_empty: ExtensionDescriptor,
}

static SCHEMA: LazyLock<Schema> = LazyLock::new(|| {
    let pool = DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/descriptors.binpb")).as_slice())
        .expect("the build wrote a valid schema");
    let rule = |name| pool.get_extension_by_name(name).expect("rules.proto declares it");
    Schema {
        length: rule("alohomora.rules.length"),
        max_bytes: rule("alohomora.rules.max_bytes"),
        max_count: rule("alohomora.rules.max_count"),
        not_empty: rule("alohomora.rules.not_empty"),
        pool,
    }
});

/// Looks at the bytes themselves, since every decoder keeps only the last of several values.
fn check_once(mut bytes: &[u8], descriptor: &MessageDescriptor) -> Result<(), LoadError> {
    let mut seen = HashSet::new();
    while !bytes.is_empty() {
        let (number, wire_type) = decode_key(&mut bytes)?;
        let Some(field) = descriptor.get_field(number) else {
            skip_field(wire_type, number, &mut bytes, DecodeContext::default())?;
            continue;
        };
        let name = match field.containing_oneof() {
            Some(oneof) => oneof.full_name().to_owned(),
            None => field.full_name().to_owned(),
        };
        if !field.is_list() && !seen.insert(name.clone()) {
            return Err(LoadError::Duplicate(name));
        }
        match (field.kind(), wire_type) {
            (Kind::Message(child), WireType::LengthDelimited) => {
                let length = decode_varint(&mut bytes)? as usize;
                let (inside, rest) = bytes.split_at(length);
                check_once(inside, &child)?;
                bytes = rest;
            }
            _ => skip_field(wire_type, number, &mut bytes, DecodeContext::default())?,
        }
    }
    Ok(())
}

fn check(message: &DynamicMessage) -> Result<(), LoadError> {
    let descriptor = message.descriptor();
    if let Some(unknown) = message.unknown_fields().next() {
        return Err(LoadError::UnknownField {
            message: descriptor.name().to_owned(),
            number: unknown.number(),
        });
    }
    // `optional` makes a oneof of its own, which is not one of the schema's.
    for oneof in descriptor.oneofs().filter(|oneof| !is_optional(oneof)) {
        if !oneof.fields().any(|field| message.has_field(&field)) {
            return Err(LoadError::Missing(oneof.full_name().to_owned()));
        }
    }
    for field in descriptor.fields() {
        check_field(message, &field)?;
    }
    Ok(())
}

fn is_optional(oneof: &OneofDescriptor) -> bool {
    oneof
        .fields()
        .any(|field| field.field_descriptor_proto().proto3_optional())
}

fn check_field(message: &DynamicMessage, field: &FieldDescriptor) -> Result<(), LoadError> {
    let may_be_absent = field.containing_oneof().is_some();
    if may_be_absent && !message.has_field(field) {
        return Ok(());
    }
    if matches!(field.kind(), Kind::Message(_)) && !field.is_list() && !message.has_field(field) {
        return Err(LoadError::Missing(field.full_name().to_owned()));
    }
    let value = message.get_field(field);
    let is_empty = match value.as_ref() {
        Value::List(values) => values.is_empty(),
        Value::String(text) => text.is_empty(),
        _ => false,
    };
    if is_empty && field.options().has_extension(&SCHEMA.not_empty) {
        return Err(LoadError::Empty(field.full_name().to_owned()));
    }
    match value.as_ref() {
        Value::List(values) => {
            check_limit(values.len(), field, &SCHEMA.max_count)?;
            values.iter().try_for_each(|value| check_value(value, field))
        }
        value => check_value(value, field),
    }
}

fn check_value(value: &Value, field: &FieldDescriptor) -> Result<(), LoadError> {
    match (value, field.kind()) {
        (Value::Message(message), _) => check(message),
        (Value::EnumNumber(number), Kind::Enum(values)) if *number == 0 || values.get_value(*number).is_none() => {
            Err(LoadError::Enum {
                field: field.full_name().to_owned(),
                value: *number,
            })
        }
        (Value::Bytes(bytes), _) if !has_allowed_length(bytes.len(), field) => Err(LoadError::Length {
            field: field.full_name().to_owned(),
            actual: bytes.len(),
        }),
        (Value::Bytes(bytes), _) => check_limit(bytes.len(), field, &SCHEMA.max_bytes),
        (Value::String(text), _) => check_limit(text.len(), field, &SCHEMA.max_bytes),
        _ => Ok(()),
    }
}

fn check_limit(actual: usize, field: &FieldDescriptor, rule: &ExtensionDescriptor) -> Result<(), LoadError> {
    let options = field.options();
    if !options.has_extension(rule) {
        return Ok(());
    }
    let limit = options.get_extension(rule).as_u32().expect("the option is a uint32");
    if actual > limit as usize {
        return Err(LoadError::OverLimit {
            field: field.full_name().to_owned(),
            actual,
            limit,
        });
    }
    Ok(())
}

fn has_allowed_length(actual: usize, field: &FieldDescriptor) -> bool {
    let options = field.options();
    let lengths = options.get_extension(&SCHEMA.length);
    let lengths = lengths.as_list().expect("the option is repeated");
    lengths.is_empty()
        || lengths
            .iter()
            .any(|length| length.as_u32().map(|n| n as usize) == Some(actual))
}
