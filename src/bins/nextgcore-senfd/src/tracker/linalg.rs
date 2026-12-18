//! The small dense linear algebra the tracker needs: fixed-size f64 arrays,
//! with no allocation and a fixed operation order, so the same inputs give the
//! same bits on every run.

pub type V3 = [f64; 3];
pub type M3 = [[f64; 3]; 3];
pub type V6 = [f64; 6];
pub type M6 = [[f64; 6]; 6];

/// `a · b` for an `R×K` and a `K×C` matrix.
pub fn mul<const R: usize, const K: usize, const C: usize>(
    a: &[[f64; K]; R],
    b: &[[f64; C]; K],
) -> [[f64; C]; R] {
    let mut out = [[0.0; C]; R];
    for i in 0..R {
        for j in 0..C {
            let mut s = 0.0;
            for k in 0..K {
                s += a[i][k] * b[k][j];
            }
            out[i][j] = s;
        }
    }
    out
}

/// `a · b` for an `R×K` matrix and a `K`-vector.
pub fn mul_v<const R: usize, const K: usize>(a: &[[f64; K]; R], v: &[f64; K]) -> [f64; R] {
    let mut out = [0.0; R];
    for i in 0..R {
        let mut s = 0.0;
        for k in 0..K {
            s += a[i][k] * v[k];
        }
        out[i] = s;
    }
    out
}

/// The transpose of an `R×C` matrix.
pub fn t<const R: usize, const C: usize>(a: &[[f64; C]; R]) -> [[f64; R]; C] {
    let mut out = [[0.0; R]; C];
    for i in 0..R {
        for j in 0..C {
            out[j][i] = a[i][j];
        }
    }
    out
}

pub fn add<const R: usize, const C: usize>(a: &[[f64; C]; R], b: &[[f64; C]; R]) -> [[f64; C]; R] {
    let mut out = *a;
    for i in 0..R {
        for j in 0..C {
            out[i][j] += b[i][j];
        }
    }
    out
}

pub fn sub<const R: usize, const C: usize>(a: &[[f64; C]; R], b: &[[f64; C]; R]) -> [[f64; C]; R] {
    let mut out = *a;
    for i in 0..R {
        for j in 0..C {
            out[i][j] -= b[i][j];
        }
    }
    out
}

pub fn identity<const N: usize>() -> [[f64; N]; N] {
    let mut out = [[0.0; N]; N];
    for (i, row) in out.iter_mut().enumerate() {
        row[i] = 1.0;
    }
    out
}

/// `(a + aᵀ) / 2`: removes the rounding asymmetry a covariance update leaves.
pub fn symmetrize<const N: usize>(a: &[[f64; N]; N]) -> [[f64; N]; N] {
    let mut out = *a;
    for i in 0..N {
        for j in (i + 1)..N {
            let m = 0.5 * (a[i][j] + a[j][i]);
            out[i][j] = m;
            out[j][i] = m;
        }
    }
    out
}

pub fn det3(m: &M3) -> f64 {
    m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
        - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
        + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
}

/// The inverse of a 3×3 matrix by cofactors; `None` when it is singular or not
/// finite (a degenerate innovation covariance, never a panic).
pub fn inv3(m: &M3) -> Option<M3> {
    let d = det3(m);
    if !d.is_finite() || d.abs() < 1e-300 {
        return None;
    }
    let c =
        |r0: usize, r1: usize, c0: usize, c1: usize| m[r0][c0] * m[r1][c1] - m[r0][c1] * m[r1][c0];
    let adj = [
        [c(1, 2, 1, 2), -c(0, 2, 1, 2), c(0, 1, 1, 2)],
        [-c(1, 2, 0, 2), c(0, 2, 0, 2), -c(0, 1, 0, 2)],
        [c(1, 2, 0, 1), -c(0, 2, 0, 1), c(0, 1, 0, 1)],
    ];
    let mut out = [[0.0; 3]; 3];
    for i in 0..3 {
        for j in 0..3 {
            out[i][j] = adj[i][j] / d;
        }
    }
    if out.iter().flatten().all(|x| x.is_finite()) {
        Some(out)
    } else {
        None
    }
}

/// `vᵀ · m · v` for a 3-vector.
pub fn quad3(m: &M3, v: &V3) -> f64 {
    let mv = mul_v(m, v);
    v[0] * mv[0] + v[1] * mv[1] + v[2] * mv[2]
}

/// The eigenvalues of a symmetric 2×2 matrix `[[a, b], [b, c]]`, largest
/// first, and the angle of the first one's eigenvector measured from the
/// first axis towards the second, in radians in (−π/2, π/2].
pub fn eig_sym2(a: f64, b: f64, c: f64) -> (f64, f64, f64) {
    let mean = 0.5 * (a + c);
    let half_diff = 0.5 * (a - c);
    let r = (half_diff * half_diff + b * b).sqrt();
    let l1 = mean + r;
    let l2 = mean - r;
    // The major axis of [[a, b], [b, c]] is at 0.5·atan2(2b, a − c) from axis 1.
    let theta = 0.5 * (2.0 * b).atan2(a - c);
    (l1, l2.max(0.0), theta)
}
