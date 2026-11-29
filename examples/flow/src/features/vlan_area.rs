//! Tags each connection endpoint with the VLAN area its subnet belongs to.
//!
//! The areas come from an IPAM-style CSV with `Subnet Number` (a CIDR, e.g.
//! 10.1.2.32/27) and `VLAN Area` columns; other columns are ignored. Each
//! distinct area gets an id 1..=255 in name order, and 0 means no listed
//! subnet holds the address. Lookups are longest-prefix-match, so a /27 inside
//! a listed /24 takes the /27's area. Matching uses the full address, so the
//! area can be finer than the stored /24 prefix.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;

const SUBNET_COL: &str = "Subnet Number";
const AREA_COL: &str = "VLAN Area";

#[derive(Debug, Default)]
pub struct VlanAreas {
    /// Area names; id i is names[i - 1].
    names: Vec<String>,
    /// Per prefix length, longest first: masked network -> area id.
    v4: Vec<(u32, HashMap<u32, u8>)>,
    v6: Vec<(u32, HashMap<u128, u8>)>,
}

fn mask4(ip: u32, len: u32) -> u32 {
    if len == 0 {
        0
    } else {
        ip & (u32::MAX << (32 - len))
    }
}

fn mask6(ip: u128, len: u32) -> u128 {
    if len == 0 {
        0
    } else {
        ip & (u128::MAX << (128 - len))
    }
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u32), String> {
    let (addr, len) = s.split_once('/').ok_or("no /prefix length")?;
    let addr: IpAddr = addr.trim().parse().map_err(|e| format!("{e}"))?;
    let len: u32 = len
        .trim()
        .parse()
        .map_err(|e| format!("prefix length: {e}"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if len > max {
        return Err(format!("prefix length {len} > {max}"));
    }
    Ok((addr, len))
}

/// Inserts into the table for `len`, keeping tables sorted longest first.
fn insert<K: std::hash::Hash + Eq>(
    tables: &mut Vec<(u32, HashMap<K, u8>)>,
    len: u32,
    net: K,
    id: u8,
) -> Option<u8> {
    let i = match tables.iter().position(|(l, _)| *l <= len) {
        Some(i) if tables[i].0 == len => i,
        Some(i) => {
            tables.insert(i, (len, HashMap::new()));
            i
        }
        None => {
            tables.push((len, HashMap::new()));
            tables.len() - 1
        }
    };
    tables[i].1.insert(net, id)
}

impl VlanAreas {
    pub fn load(path: &Path) -> Result<Self, String> {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .from_path(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let headers = rdr
            .headers()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let col = |name: &str| {
            headers
                .iter()
                .position(|h| h.trim() == name)
                .ok_or_else(|| format!("{}: no {name:?} column", path.display()))
        };
        let (subnet_i, area_i) = (col(SUBNET_COL)?, col(AREA_COL)?);

        let mut rows = Vec::new();
        let mut no_area = 0usize;
        for (n, rec) in rdr.records().enumerate() {
            let line = n + 2;
            let rec = rec.map_err(|e| format!("{}:{line}: {e}", path.display()))?;
            let subnet = rec.get(subnet_i).unwrap_or("").trim();
            let area = rec.get(area_i).unwrap_or("").trim();
            if subnet.is_empty() {
                continue;
            }
            if area.is_empty() {
                no_area += 1;
                continue;
            }
            let cidr = parse_cidr(subnet)
                .map_err(|e| format!("{}:{line}: {subnet:?}: {e}", path.display()))?;
            rows.push((cidr, area.to_string(), line));
        }

        let names: Vec<String> = rows
            .iter()
            .map(|(_, a, _)| a.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if names.len() > u8::MAX as usize {
            return Err(format!(
                "{}: {} VLAN areas, at most {} fit in a u8",
                path.display(),
                names.len(),
                u8::MAX
            ));
        }
        let id_of: HashMap<&str, u8> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.as_str(), i as u8 + 1))
            .collect();

        let mut me = VlanAreas {
            names: names.clone(),
            ..Default::default()
        };
        let mut conflicts = 0usize;
        for ((addr, len), area, line) in &rows {
            let id = id_of[area.as_str()];
            let prev = match addr {
                IpAddr::V4(a) => insert(&mut me.v4, *len, mask4(u32::from(*a), *len), id),
                IpAddr::V6(a) => insert(&mut me.v6, *len, mask6(u128::from(*a), *len), id),
            };
            if let Some(p) = prev.filter(|&p| p != id) {
                conflicts += 1;
                eprintln!(
                    "warning: {}:{line}: {addr}/{len} listed as both {:?} and {area:?}; \
                     keeping {area:?}",
                    path.display(),
                    me.names[p as usize - 1]
                );
            }
        }

        let nested = me.count_nested();
        println!(
            "VLAN areas: {} subnets in {} areas from {} ({} rows without an area skipped, \
             {} nested in a shorter listed prefix, {} conflicting duplicates)",
            rows.len(),
            names.len(),
            path.display(),
            no_area,
            nested,
            conflicts
        );
        Ok(me)
    }

    /// Listed subnets that sit inside another, shorter listed one.
    fn count_nested(&self) -> usize {
        fn count<K: Copy + Eq + std::hash::Hash>(
            t: &[(u32, HashMap<K, u8>)],
            mask: impl Fn(K, u32) -> K,
        ) -> usize {
            t.iter()
                .enumerate()
                .map(|(i, (_, nets))| {
                    nets.keys()
                        .filter(|&&n| t[i + 1..].iter().any(|(l, m)| m.contains_key(&mask(n, *l))))
                        .count()
                })
                .sum()
        }
        count(&self.v4, mask4) + count(&self.v6, mask6)
    }

    /// Area id of `ip`'s longest listed prefix, or 0.
    pub fn lookup(&self, ip: IpAddr) -> u8 {
        match ip {
            IpAddr::V4(a) => {
                let ip = u32::from(a);
                self.v4
                    .iter()
                    .find_map(|(l, m)| m.get(&mask4(ip, *l)).copied())
            }
            IpAddr::V6(a) => {
                let ip = u128::from(a);
                self.v6
                    .iter()
                    .find_map(|(l, m)| m.get(&mask6(ip, *l)).copied())
            }
        }
        .unwrap_or(0)
    }

    /// id -> name, as written next to the run's parquet files.
    pub fn id_names(&self) -> BTreeMap<u8, &str> {
        self.names
            .iter()
            .enumerate()
            .map(|(i, n)| (i as u8 + 1, n.as_str()))
            .collect()
    }
}

static AREAS: OnceLock<VlanAreas> = OnceLock::new();

/// Sets the process-wide table; without a call every lookup is 0.
pub fn init(areas: VlanAreas) {
    AREAS.set(areas).expect("vlan areas set once");
}

#[inline]
pub fn lookup(ip: IpAddr) -> u8 {
    AREAS.get().map_or(0, |a| a.lookup(ip))
}

/// (source area, destination area) of a connection.
#[inline]
pub fn lookup_pair(conn: &iris_datatypes::ConnRecord) -> (u8, u8) {
    (
        lookup(conn.five_tuple.orig.ip()),
        lookup(conn.five_tuple.resp.ip()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn load(csv: &str) -> VlanAreas {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("vlan_area_test_{}_{n}.csv", std::process::id()));
        std::fs::File::create(&p)
            .unwrap()
            .write_all(csv.as_bytes())
            .unwrap();
        let a = VlanAreas::load(&p).unwrap();
        std::fs::remove_file(&p).ok();
        a
    }

    const HDR: &str = "Subnet Number,Nodes,Used Int,Used DHCP,Used IPC,Used Total,Free Addrs,\
                       VLAN Area,VLAN Number,Local Network Name\n";

    #[test]
    fn longest_prefix_wins() {
        let a = load(&format!(
            "{HDR}10.1.2.0/24,256,,,,,,Residential,10,\"Hall, east\"\n\
             10.1.2.32/27,32,,,,,,Campus,20,lab\n\
             10.9.0.0/16,,,,,,,,30,no area\n\
             2001:db8::/48,,,,,,,Campus,40,v6\n"
        ));
        let (campus, res) = (1, 2); // name order
        assert_eq!(
            a.id_names(),
            BTreeMap::from([(1, "Campus"), (2, "Residential")])
        );
        assert_eq!(a.lookup("10.1.2.33".parse().unwrap()), campus);
        assert_eq!(a.lookup("10.1.2.63".parse().unwrap()), campus);
        assert_eq!(a.lookup("10.1.2.64".parse().unwrap()), res);
        assert_eq!(a.lookup("10.1.2.31".parse().unwrap()), res);
        assert_eq!(a.lookup("10.1.3.1".parse().unwrap()), 0);
        assert_eq!(a.lookup("10.9.1.1".parse().unwrap()), 0);
        assert_eq!(a.lookup("2001:db8:0:5::1".parse().unwrap()), campus);
        assert_eq!(a.lookup("2001:db9::1".parse().unwrap()), 0);
        assert_eq!(a.count_nested(), 1);
    }

    #[test]
    fn host_bits_in_listed_subnet_are_ignored() {
        let a = load(&format!("{HDR}10.1.2.40/27,,,,,,,Campus,,\n"));
        assert_eq!(a.lookup("10.1.2.32".parse().unwrap()), 1);
    }
}
