//! Global nearest neighbour: the minimum-cost assignment of tracks to
//! detections (Hungarian method, O(n²m)), with a gate.

/// The cost of a pair outside the gate. It dominates any sum of gated costs,
/// so the solver first maximises the number of gated pairs and then minimises
/// their total cost; pairs at this cost are dropped from the result.
const OUTSIDE: f64 = 1e9;

/// The gated minimum-cost assignment. `cost[i][j]` is the cost of row `i`
/// against column `j`, or `None` outside the gate. Returns `(row, column)`
/// pairs, sorted by row. Deterministic: the same matrix always gives the same
/// pairs.
pub fn assign(cost: &[Vec<Option<f64>>], cols: usize) -> Vec<(usize, usize)> {
    let rows = cost.len();
    if rows == 0 || cols == 0 {
        return Vec::new();
    }
    let at = |i: usize, j: usize| cost[i][j].unwrap_or(OUTSIDE);
    let mut pairs: Vec<(usize, usize)> = if rows <= cols {
        hungarian(rows, cols, at)
    } else {
        hungarian(cols, rows, |i, j| at(j, i))
            .into_iter()
            .map(|(c, r)| (r, c))
            .collect()
    };
    pairs.retain(|&(i, j)| cost[i][j].is_some());
    pairs.sort_unstable();
    pairs
}

/// The minimum-cost assignment of every one of `n` rows to a distinct one of
/// `m` ≥ `n` columns (the shortest augmenting path form with potentials).
fn hungarian(n: usize, m: usize, a: impl Fn(usize, usize) -> f64) -> Vec<(usize, usize)> {
    // 1-based arrays, column 0 the virtual start.
    let mut u = vec![0.0; n + 1];
    let mut v = vec![0.0; m + 1];
    let mut p = vec![0usize; m + 1]; // p[j]: the row matched to column j
    let mut way = vec![0usize; m + 1];
    for i in 1..=n {
        p[0] = i;
        let mut j0 = 0usize;
        let mut minv = vec![f64::INFINITY; m + 1];
        let mut used = vec![false; m + 1];
        loop {
            used[j0] = true;
            let i0 = p[j0];
            let mut delta = f64::INFINITY;
            let mut j1 = 0usize;
            for j in 1..=m {
                if !used[j] {
                    let cur = a(i0 - 1, j - 1) - u[i0] - v[j];
                    if cur < minv[j] {
                        minv[j] = cur;
                        way[j] = j0;
                    }
                    if minv[j] < delta {
                        delta = minv[j];
                        j1 = j;
                    }
                }
            }
            for j in 0..=m {
                if used[j] {
                    u[p[j]] += delta;
                    v[j] -= delta;
                } else {
                    minv[j] -= delta;
                }
            }
            j0 = j1;
            if p[j0] == 0 {
                break;
            }
        }
        loop {
            let j1 = way[j0];
            p[j0] = p[j1];
            j0 = j1;
            if j0 == 0 {
                break;
            }
        }
    }
    (1..=m)
        .filter(|&j| p[j] != 0)
        .map(|j| (p[j] - 1, j - 1))
        .collect()
}
