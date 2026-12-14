use anyhow::{Context, Result, ensure};
use peko_client_core::config::PROFILE_LIMIT;
use serde::{Deserialize, Deserializer, de};
use serde_saphyr::{Spanned, Tagged};
use std::{fmt, thread};
use yaml_serde::{Mapping, Value};

pub(crate) fn parse(source: &str) -> Result<Value> {
    ensure!(
        source.len() <= PROFILE_LIMIT,
        "Profile exceeds the import size limit"
    );
    // Match the core's lexical fields, nesting limit, and alias budget. Use
    // its stack size so the depth check runs before a small Node-API worker's
    // stack is exhausted. Avoid including private YAML excerpts in errors.
    let parsed = thread::scope(|scope| -> Result<_> {
        let parser = thread::Builder::new()
            .name("harmony-profile-yaml".into())
            .stack_size(8 << 20)
            .spawn_scoped(scope, || {
                let options = serde_saphyr::options! {
                    strict_booleans: true,
                    reject_unsupported_tags: true,
                    ignore_binary_tag_for_string: true,
                    non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
                    budget: serde_saphyr::budget! { max_depth: 32 },
                    with_snippet: false,
                };
                serde_saphyr::with_deserializer_from_str_with_options(source, options, |de| {
                    de::DeserializeSeed::deserialize(
                        ProfileValue {
                            shape: Shape::Map(Fields::Profile),
                            source,
                        },
                        de,
                    )
                })
            })?;
        parser
            .join()
            .map_err(|_| anyhow::anyhow!("Profile YAML parser panicked"))?
            .map_err(Into::into)
    })?;
    let map = parsed.as_mapping().context("Expected a profile mapping")?;
    ensure!(
        map.contains_key("proxies") || map.contains_key("proxy-providers"),
        "Expected proxies or proxy-providers"
    );
    Ok(parsed)
}

pub(crate) fn render(prepared: &Value) -> Result<String> {
    // Shared runtime transforms use yaml_serde. Emit with the core's quoting
    // rules so a string like TrUe or a literal << key keeps its meaning.
    let options = serde_saphyr::ser_options! { folded_wrap_chars: usize::MAX };
    Ok(serde_saphyr::to_string_with_options(prepared, options)?)
}

#[derive(Clone, Copy)]
enum Shape {
    Value,
    Text,
    TextList,
    Map(Fields),
    List(Fields),
}

#[derive(Clone, Copy)]
enum Fields {
    Profile,
    Module,
    Group,
    ProxyProviders,
    RuleProviders,
    ProxyProvider,
    RuleProvider,
    Dns,
    HttpAction,
    TextKeys,
}

impl Fields {
    fn value(self, key: &Value) -> Shape {
        use Fields::*;
        use Shape::*;

        match (self, key.as_str()) {
            (Profile, Some("proxy-providers")) => Map(ProxyProviders),
            (Profile, Some("rule-providers")) => Map(RuleProviders),
            (Profile, Some("profile-modules")) => List(Module),
            (Profile, Some("proxy-groups")) => List(Group),
            (Profile, Some("http-actions")) => List(HttpAction),
            (Profile, Some("dns")) => Map(Dns),
            (Profile, Some("sub-rules" | "hosts")) | (Module, Some("hosts")) => Map(TextKeys),
            (Dns, Some("nameserver-policy" | "proxy-server-nameserver-policy")) => Map(TextKeys),
            (Group, Some("app-route-source-ids" | "node-name-contains")) => Map(TextKeys),
            (ProxyProviders, _) => Map(ProxyProvider),
            (RuleProviders, _) => Map(RuleProvider),
            (Module, Some("name"))
            | (Group, Some("name" | "empty-fallback" | "filter" | "exclude-filter"))
            | (
                ProxyProvider,
                Some("proxy" | "dialer-proxy" | "path" | "filter" | "exclude-filter"),
            )
            | (RuleProvider, Some("proxy" | "dialer-proxy" | "path"))
            | (HttpAction, Some("proxy")) => Text,
            (Group, Some("proxies" | "use")) => TextList,
            _ => Value,
        }
    }
}

#[derive(Clone, Copy)]
struct ProfileValue<'a> {
    shape: Shape,
    source: &'a str,
}

impl<'de> de::DeserializeSeed<'de> for ProfileValue<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        match self.shape {
            Shape::Text => {
                Ok(Option::<String>::deserialize(deserializer)?.map_or(Value::Null, Value::from))
            }
            Shape::Value => {
                let node = LocatedValue::deserialize(deserializer)?;
                into_legacy_value(node, self.source).map_err(de::Error::custom)
            }
            _ => deserializer.deserialize_any(self),
        }
    }
}

impl<'de> de::Visitor<'de> for ProfileValue<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a profile YAML value of the expected shape")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<S: de::SeqAccess<'de>>(self, mut sequence: S) -> Result<Value, S::Error> {
        let shape = match self.shape {
            Shape::List(fields) => Shape::Map(fields),
            Shape::TextList => Shape::Text,
            _ => return Err(de::Error::invalid_type(de::Unexpected::Seq, &self)),
        };
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element_seed(Self { shape, ..self })? {
            values.push(value);
        }
        Ok(Value::Sequence(values))
    }

    fn visit_map<M: de::MapAccess<'de>>(self, mut entries: M) -> Result<Value, M::Error> {
        let fields = match self.shape {
            Shape::Map(fields) => fields,
            _ => return Err(de::Error::invalid_type(de::Unexpected::Map, &self)),
        };
        let mut map = Mapping::new();
        loop {
            let key = match fields {
                Fields::ProxyProviders | Fields::RuleProviders | Fields::TextKeys => {
                    entries.next_key::<String>()?.map(Value::from)
                }
                _ => entries.next_key::<Value>()?,
            };
            let Some(key) = key else { break };
            let shape = fields.value(&key);
            if map
                .insert(key, entries.next_value_seed(Self { shape, ..self })?)
                .is_some()
            {
                return Err(de::Error::custom(match fields {
                    Fields::ProxyProviders | Fields::RuleProviders => "Duplicate provider name",
                    _ => "Duplicate profile YAML name",
                }));
            }
        }
        Ok(Value::Mapping(map))
    }
}

type LocatedValue = Tagged<Spanned<LegacyValue>>;

enum LegacyValue {
    Scalar(Value),
    Sequence(Vec<LocatedValue>),
    Mapping(Vec<(String, LocatedValue)>),
}

impl<'de> Deserialize<'de> for LegacyValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = LegacyValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a YAML value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(Value::Null))
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(value.into()))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(value.into()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(value.into()))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(value.into()))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<LegacyValue, E> {
                self.visit_string(value.to_owned())
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<LegacyValue, E> {
                Ok(LegacyValue::Scalar(value.into()))
            }

            fn visit_seq<S: de::SeqAccess<'de>>(
                self,
                mut sequence: S,
            ) -> Result<LegacyValue, S::Error> {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(LegacyValue::Sequence(values))
            }

            fn visit_map<M: de::MapAccess<'de>>(
                self,
                mut entries: M,
            ) -> Result<LegacyValue, M::Error> {
                // Template maps can define anchors later used as lexical names.
                let mut values = Vec::new();
                while let Some(pair) = entries.next_entry()? {
                    values.push(pair);
                }
                Ok(LegacyValue::Mapping(values))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn into_legacy_value(Tagged(located, tag): LocatedValue, source: &str) -> Result<Value> {
    match located.value {
        LegacyValue::Scalar(value) => {
            // Untagged typed scalars came from plain tokens. Resolve those with the
            // previous importer's schema. For aliases, use the definition's bytes.
            if tag.is_none()
                && (value.is_bool() || value.is_number() || value.is_null())
                && let Some(raw) = scalar_source(located.defined.span(), source)
            {
                return yaml_serde::from_str(raw).context("Invalid profile scalar");
            }
            Ok(value)
        }
        LegacyValue::Sequence(values) => values
            .into_iter()
            .map(|value| into_legacy_value(value, source))
            .collect::<Result<_>>()
            .map(Value::Sequence),
        LegacyValue::Mapping(entries) => {
            let mut map = Mapping::new();
            for (key, value) in entries {
                ensure!(
                    map.insert(key.into(), into_legacy_value(value, source)?)
                        .is_none(),
                    "Duplicate profile YAML name"
                );
            }
            Ok(Value::Mapping(map))
        }
    }
}

fn scalar_source(span: serde_saphyr::Span, source: &str) -> Option<&str> {
    let start = span.byte_offset()? as usize;
    let length = span.byte_len()? as usize;
    source.get(start..start.checked_add(length)?)
}
