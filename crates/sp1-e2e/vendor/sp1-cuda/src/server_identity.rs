pub(crate) fn matches_spawned_server(expected: Option<u32>, actual: Option<i32>) -> bool {
    expected.is_some() && expected == actual.and_then(|pid| u32::try_from(pid).ok())
}

pub(crate) fn server_device_mask(inherited: Option<&str>, index: u32) -> Result<String, &'static str> {
    let Some(value) = inherited else { return Ok(index.to_string()); };
    let devices: Vec<_> = value.split(',').collect();
    if devices.len() > 1 && devices.iter().any(|device| device.starts_with("MIG-")) {
        return Err("multiple or mixed MIG visibility is unsupported");
    }
    for (i, device) in devices.iter().enumerate() {
        let numeric = !device.is_empty() && device.bytes().all(|c| c.is_ascii_digit());
        let uuid = (device.starts_with("GPU-") || device.starts_with("MIG-"))
            && device.len() > 4 && device.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'/');
        if (!numeric && !uuid) || devices[..i].contains(device) {
            return Err("invalid inherited CUDA visibility");
        }
    }
    devices.get(index as usize).map(|value| (*value).to_string()).ok_or("CUDA device index outside inherited allocation")
}

#[cfg(test)]
mod tests {
    use super::{server_device_mask, matches_spawned_server};
    #[test]
    fn rejects_unknown_or_wrong_server_peer() {
        assert!(matches_spawned_server(Some(123), Some(123)));
        assert!(!matches_spawned_server(Some(123), Some(124)));
        assert!(!matches_spawned_server(None, Some(123)));
        assert!(!matches_spawned_server(Some(123), None));
        assert!(!matches_spawned_server(Some(123), Some(-1)));
    }
    #[test]
    fn selects_only_from_inherited_allocation() {
        assert_eq!(server_device_mask(None, 2).unwrap(), "2");
        assert_eq!(server_device_mask(Some("MIG-deadbeef"), 0).unwrap(), "MIG-deadbeef");
        assert_eq!(server_device_mask(Some("GPU-aaaa,GPU-bbbb"), 1).unwrap(), "GPU-bbbb");
        assert_eq!(server_device_mask(Some("2,5"), 0).unwrap(), "2");
        assert!(server_device_mask(Some("MIG-deadbeef"), 1).is_err());
        assert!(server_device_mask(Some(""), 0).is_err());
        assert!(server_device_mask(Some("-1"), 0).is_err());
        assert!(server_device_mask(Some("2,,3"), 0).is_err());
        assert!(server_device_mask(Some("2,2"), 0).is_err());
        assert!(server_device_mask(Some("GPU-aaaa,-1"), 0).is_err());
        assert!(server_device_mask(Some("0,1"), 2).is_err());
        assert!(server_device_mask(Some("MIG-GPU-aaaa/1/2,MIG-GPU-bbbb/1/2"), 0).is_err());
        assert!(server_device_mask(Some("0,MIG-GPU-aaaa/1/2"), 0).is_err());
    }
}
