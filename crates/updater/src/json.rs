//! Strict JSON (P007-update-format section 5): UTF-8, no trailing data,
//! unknown fields refused by the derived structs, and duplicate keys refused
//! in every object. Derived structs refuse a repeated field themselves;
//! the one free-form map type, [`UniqueMap`], refuses a repeated key.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Parses a whole buffer as one JSON value of type `T`.
pub fn parse_strict<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    serde_json::from_slice(bytes).ok()
}

/// A JSON object whose keys must be unique.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UniqueMap<K: Ord, V>(pub BTreeMap<K, V>);

impl<'de, K, V> Deserialize<'de> for UniqueMap<K, V>
where
    K: Ord + Deserialize<'de>,
    V: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor<K, V>(PhantomData<(K, V)>);

        impl<'de, K, V> Visitor<'de> for UniqueVisitor<K, V>
        where
            K: Ord + Deserialize<'de>,
            V: Deserialize<'de>,
        {
            type Value = UniqueMap<K, V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((key, value)) = access.next_entry::<K, V>()? {
                    if map.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                }
                Ok(UniqueMap(map))
            }
        }

        deserializer.deserialize_map(UniqueVisitor(PhantomData))
    }
}

impl<K: Ord + Serialize, V: Serialize> Serialize for UniqueMap<K, V> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Probe {
        #[allow(dead_code)] // read by the derived deserializer only
        a: u64,
        #[allow(dead_code)] // read by the derived deserializer only
        m: UniqueMap<String, u64>,
    }

    #[test]
    fn strict_parse_refuses_duplicates_unknown_fields_and_trailing_data() {
        assert!(parse_strict::<Probe>(br#"{"a":1,"m":{"x":1,"y":2}}"#).is_some());
        assert!(parse_strict::<Probe>(br#"{"a":1,"a":2,"m":{}}"#).is_none());
        assert!(parse_strict::<Probe>(br#"{"a":1,"m":{"x":1,"x":2}}"#).is_none());
        assert!(parse_strict::<Probe>(br#"{"a":1,"m":{},"b":0}"#).is_none());
        assert!(parse_strict::<Probe>(br#"{"a":1,"m":{}} {}"#).is_none());
        assert!(parse_strict::<Probe>(b"{\"a\":1,\"m\":{\"\xff\":1}}").is_none());
    }
}
