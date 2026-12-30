//! The name of a UE in a log line.

/// The name of a UE for a log line at info level or above (#2656): the same for one
/// identity (SUPI, SUCI, GPSI or PEI) in all lines of one run of the NF, and it says
/// nothing of the identity. The key is random and not kept, so nobody can try the
/// SUPIs one after the other. An NF that uses it logs at debug level which identity a
/// name stands for.
pub fn log_ue<S: AsRef<str> + ?Sized>(ue: &S) -> String {
    static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    let name = std::hash::BuildHasher::hash_one(KEY.get_or_init(Default::default), ue.as_ref());
    format!("ue-{:08x}", name as u32)
}
