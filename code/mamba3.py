"""Pure-PyTorch Mamba-3 style selective state-space mixer (causal), parallel (quadratic) form.

Mamba-3 ingredients implemented (Lahoti et al., ICLR 2026):
  * exponential-trapezoidal discretisation: h_t = a_t h_{t-1} + (1-l_t) d_t a_t B_{t-1} x_{t-1} + l_t d_t B_t x_t
  * complex-valued state realised as data-dependent rotary angles on B and C
  * B/C normalisation (RMSNorm) with learnable per-head biases, no short causal convolution
Switches (same-family ablations):
  trapezoid=False -> Euler/ZOH-style input weight d_s (Mamba-2 recurrence)
  complex_state=False -> real-valued state (no rotation)
  bc_norm=False -> no B/C normalisation and no biases, adds back a short causal conv (Mamba-2 block)
With all three off the block is a Mamba-2 (SSD, scalar decay per head) block.
Sequences here are short (<= 256 messages), so the O(T^2) masked form is exact and fast.
"""
import math

import torch
import torch.nn as nn
import torch.nn.functional as F


class RMSNorm(nn.Module):
    def __init__(self, d, eps=1e-6):
        super().__init__()
        self.w = nn.Parameter(torch.ones(d))
        self.eps = eps

    def forward(self, x):
        return x * torch.rsqrt(x.pow(2).mean(-1, keepdim=True) + self.eps) * self.w


def rotate(x, ang):
    """Rotate pairs of the last dim of x (..., N) by angles ang (..., N/2)."""
    x1, x2 = x[..., 0::2], x[..., 1::2]
    c, s = torch.cos(ang), torch.sin(ang)
    return torch.stack((x1 * c - x2 * s, x1 * s + x2 * c), dim=-1).flatten(-2)


class Mamba3Mixer(nn.Module):
    def __init__(self, d_model, d_state=16, n_heads=4, expand=2,
                 trapezoid=True, complex_state=True, bc_norm=True):
        super().__init__()
        self.d_inner = expand * d_model
        self.h = n_heads
        self.p = self.d_inner // n_heads
        self.n = d_state
        self.trapezoid, self.complex_state, self.bc_norm = trapezoid, complex_state, bc_norm
        # projections: x, z (gate), B, C, dt, lambda, theta
        n_ang = d_state // 2
        self.in_proj = nn.Linear(d_model, 2 * self.d_inner + 2 * n_heads * d_state + 2 * n_heads + n_heads * n_ang)
        self.A_log = nn.Parameter(torch.log(torch.linspace(1.0, 8.0, n_heads)))
        dt = torch.exp(torch.rand(n_heads) * (math.log(0.1) - math.log(0.001)) + math.log(0.001))
        self.dt_bias = nn.Parameter(dt + torch.log(-torch.expm1(-dt)))
        self.D = nn.Parameter(torch.ones(n_heads))
        if bc_norm:
            self.B_norm, self.C_norm = RMSNorm(d_state), RMSNorm(d_state)
            self.B_bias = nn.Parameter(torch.zeros(n_heads, d_state))
            self.C_bias = nn.Parameter(torch.zeros(n_heads, d_state))
        else:
            self.conv = nn.Conv1d(self.d_inner, self.d_inner, 4, groups=self.d_inner, padding=3)
        self.out_norm = RMSNorm(self.d_inner)
        self.out_proj = nn.Linear(self.d_inner, d_model)

    def forward(self, u):  # u: (b, T, d_model)
        b, T, _ = u.shape
        H, P, N = self.h, self.p, self.n
        zx = self.in_proj(u)
        x, z, Bm, Cm, dt, lam, th = torch.split(
            zx, [self.d_inner, self.d_inner, H * N, H * N, H, H, H * (N // 2)], dim=-1)
        if not self.bc_norm:
            x = self.conv(x.transpose(1, 2))[..., :T].transpose(1, 2)
        x = F.silu(x).view(b, T, H, P)
        Bm, Cm = Bm.view(b, T, H, N), Cm.view(b, T, H, N)
        if self.bc_norm:
            Bm, Cm = self.B_norm(Bm) + self.B_bias, self.C_norm(Cm) + self.C_bias
        dt = F.softplus(dt + self.dt_bias)                          # (b,T,H)
        A = -torch.exp(self.A_log)                                  # (H,)
        logA = dt * A                                               # log decay per step (b,T,H)
        if self.complex_state:
            ang = torch.cumsum(dt.unsqueeze(-1) * torch.tanh(th.view(b, T, H, N // 2)) * math.pi, dim=1)
            Bm, Cm = rotate(Bm, ang), rotate(Cm, ang)
        # input weights w_{t,s}
        if self.trapezoid:
            lam = torch.sigmoid(lam)                                # (b,T,H)
            cur = lam * dt                                          # weight for s == t
            nxt = torch.zeros_like(dt)
            nxt[:, :-1] = (1 - lam[:, 1:]) * dt[:, 1:]              # extra weight carried to s < t
        else:
            cur, nxt = dt, torch.zeros_like(dt)
        # decay matrix L_{t,s} = exp(sum_{k=s+1..t} logA_k), causal
        cs = torch.cumsum(logA, dim=1)                              # (b,T,H)
        seg = cs.unsqueeze(2) - cs.unsqueeze(1)                     # (b,t,s,H)
        mask = torch.tril(torch.ones(T, T, dtype=torch.bool, device=u.device))
        L = torch.exp(seg.masked_fill(~mask[None, :, :, None], -float("inf")))
        eye = torch.eye(T, device=u.device, dtype=torch.bool)[None, :, :, None]
        W = torch.where(eye, cur.unsqueeze(1).expand(-1, T, -1, -1),
                        (cur + nxt).unsqueeze(1).expand(-1, T, -1, -1))  # weight indexed by s
        G = torch.einsum("bthn,bshn->btsh", Cm, Bm) * L * W        # (b,t,s,H)
        y = torch.einsum("btsh,bshp->bthp", G, x) + self.D[None, None, :, None] * x
        y = y.reshape(b, T, self.d_inner) * F.silu(z)
        return self.out_proj(self.out_norm(y))


class Block(nn.Module):
    def __init__(self, d_model, **kw):
        super().__init__()
        self.norm = RMSNorm(d_model)
        self.mixer = Mamba3Mixer(d_model, **kw)
        self.norm2 = RMSNorm(d_model)
        self.mlp = nn.Sequential(nn.Linear(d_model, 2 * d_model), nn.GELU(), nn.Linear(2 * d_model, d_model))

    def forward(self, x):
        x = x + self.mixer(self.norm(x))
        return x + self.mlp(self.norm2(x))


class SigEncoder(nn.Module):
    """Causal per-message classifier over a control-plane message stream."""

    def __init__(self, n_tokens, n_num, n_classes, d_model=64, n_layers=2, **kw):
        super().__init__()
        self.tok = nn.Embedding(n_tokens, d_model)
        self.num = nn.Linear(n_num, d_model)
        self.blocks = nn.ModuleList([Block(d_model, **kw) for _ in range(n_layers)])
        self.norm = RMSNorm(d_model)
        self.head = nn.Linear(d_model, n_classes)

    def forward(self, tok, num):
        x = self.tok(tok) + self.num(num)
        for blk in self.blocks:
            x = blk(x)
        return self.head(self.norm(x))


def _selftest():
    torch.manual_seed(0)
    for tr in (True, False):
        for cx in (True, False):
            for bn in (True, False):
                m = SigEncoder(50, 6, 3, trapezoid=tr, complex_state=cx, bc_norm=bn)
                tok = torch.randint(0, 50, (2, 40))
                num = torch.randn(2, 40, 6)
                y = m(tok, num)
                # causality: changing the future must not change the past
                tok2, num2 = tok.clone(), num.clone()
                tok2[:, 30:] = 0
                num2[:, 30:] = 0
                y2 = m(tok2, num2)
                assert torch.allclose(y[:, :30], y2[:, :30], atol=1e-5), (tr, cx, bn)
    # recurrence check of the parallel form against the explicit trapezoidal scan
    b, T, H, P, N = 2, 12, 2, 3, 4
    x, Bm, Cm = torch.randn(b, T, H, P), torch.randn(b, T, H, N), torch.randn(b, T, H, N)
    dt, lam = torch.rand(b, T, H) * 0.5, torch.rand(b, T, H)
    a = torch.exp(-dt * 2.0)
    h = torch.zeros(b, H, N, P)
    ys = []
    for t in range(T):
        h = a[:, t, :, None, None] * h + (lam[:, t] * dt[:, t])[..., None, None] * Bm[:, t, :, :, None] * x[:, t, :, None, :]
        if t > 0:
            h = h + ((1 - lam[:, t]) * dt[:, t] * a[:, t])[..., None, None] * Bm[:, t - 1, :, :, None] * x[:, t - 1, :, None, :]
        ys.append(torch.einsum("bhn,bhnp->bhp", Cm[:, t], h))
    y_scan = torch.stack(ys, 1)
    logA = torch.log(a)
    cur = lam * dt
    nxt = torch.zeros_like(dt)
    nxt[:, :-1] = (1 - lam[:, 1:]) * dt[:, 1:]
    cs = torch.cumsum(logA, 1)
    seg = cs.unsqueeze(2) - cs.unsqueeze(1)
    mask = torch.tril(torch.ones(T, T, dtype=torch.bool))
    L = torch.exp(seg.masked_fill(~mask[None, :, :, None], -float("inf")))
    eye = torch.eye(T, dtype=torch.bool)[None, :, :, None]
    W = torch.where(eye, cur.unsqueeze(1).expand(-1, T, -1, -1), (cur + nxt).unsqueeze(1).expand(-1, T, -1, -1))
    y_par = torch.einsum("btsh,bshp->bthp", torch.einsum("bthn,bshn->btsh", Cm, Bm) * L * W, x)
    assert torch.allclose(y_scan, y_par, atol=1e-5), (y_scan - y_par).abs().max()
    print("selftest ok; params", sum(p.numel() for p in SigEncoder(50, 6, 3).parameters()))


if __name__ == "__main__":
    _selftest()
