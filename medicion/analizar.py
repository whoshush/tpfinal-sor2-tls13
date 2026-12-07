#!/usr/bin/env python3
"""TP Final SOR2 - F2: analisis estadistico del tiempo de handshake TLS 1.2 vs TLS 1.3.

Uso:  python3 analizar.py handshakes_XXXX.csv [carpeta_salida]

Entrada: el CSV que genera medir.sh (una fila por handshake).
Metrica: handshake_ms = (time_appconnect - time_connect) * 1000
         Es la LATENCIA DEL HANDSHAKE TLS OBSERVADA DESDE EL CLIENTE: descuenta
         el handshake TCP, pero incluye round-trips de TLS, transmision,
         procesamiento criptografico y de protocolo en ambos extremos y demoras
         del sistema operativo/virtualizacion. No mide solo el procesamiento
         criptografico ni el trabajo del servidor posterior al Finished del cliente.
Salidas: tabla_estadisticos.csv, pruebas_version.csv, pruebas_mtls.csv,
         rtt_observado.csv, autocorrelacion.csv, resumen.txt y figuras PNG.
         Los valores p se exportan en notacion cientifica (no se redondean a 0).
Compatible con Ubuntu 24.04 (pandas 2.1, scipy 1.11, matplotlib 3.6).
"""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy import stats
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ---------- estilo (paleta categorica: slot 1 azul = TLS 1.2, slot 2 naranja = TLS 1.3) ----------
COL = {"1.2": "#257de0", "1.3": "#f47230"}
COL_AUTH = {"solo": "#008a17", "mtls": "#6a4ce2"}   # otra identidad: no reusar los colores de version
TXT, TXT2, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": TXT2,
    "axes.labelcolor": TXT, "xtick.color": TXT2, "ytick.color": TXT2,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "savefig.dpi": 300, "savefig.bbox": "tight", "figure.facecolor": "white",
})
AUTH_LBL = {"solo": "Solo servidor", "mtls": "mTLS"}
ALPHA = 0.05
SCI = lambda x: f"{x:.3e}"   # valores p en notacion cientifica


def exportar(df, ruta, cols_p):
    """Guarda el CSV redondeando las columnas comunes a 4 decimales y los valores p en notacion cientifica."""
    out = df.copy()
    for c in out.columns:
        if c in cols_p:
            out[c] = out[c].map(SCI)
        elif out[c].dtype.kind == "f":
            out[c] = out[c].round(4)
    out.to_csv(ruta, index=False)


def holm(pvals):
    """Correccion de Holm-Bonferroni (controla el error de familia)."""
    p = np.asarray(pvals, dtype=float)
    orden = np.argsort(p)
    m = len(p)
    ajust = np.empty(m)
    acum = 0.0
    for k, i in enumerate(orden):
        acum = max(acum, min(1.0, (m - k) * p[i]))
        ajust[i] = acum
    return ajust


def comparar(a, b):
    """Mann-Whitney U bilateral + tamanos de efecto (a menos b)."""
    a, b = np.asarray(a), np.asarray(b)
    u, p = stats.mannwhitneyu(a, b, alternative="two-sided")
    r_rb = 2 * u / (len(a) * len(b)) - 1          # correlacion biserial de rangos (-1..1)
    hl = np.median(np.subtract.outer(a, b))       # estimador de Hodges-Lehmann
    rng = np.random.default_rng(42)               # IC 95 % bootstrap de la diferencia de medianas
    boots = [np.median(rng.choice(a, len(a))) - np.median(rng.choice(b, len(b))) for _ in range(2000)]
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return dict(U=u, p=p, r_rb=r_rb, dif_medianas_ms=np.median(a) - np.median(b),
                ic95_lo_ms=lo, ic95_hi_ms=hi, hodges_lehmann_ms=hl)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    src = Path(sys.argv[1])
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else src.parent / "resultados"
    out.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(src, dtype={"version": str})
    total = len(df)
    errores = df[(df.http_code != 200) | (df.curl_exit != 0)]
    df = df[(df.warmup == 0) & (df.http_code == 200) & (df.curl_exit == 0)].copy()
    df["handshake_ms"] = (df.time_appconnect - df.time_connect) * 1000
    df["tcp_ms"] = df.time_connect * 1000
    rtts = sorted(df.rtt_ms.unique())

    # ---------- 1) descriptivos por escenario ----------
    def p95(x): return np.percentile(x, 95)
    def iqr(x): return np.percentile(x, 75) - np.percentile(x, 25)
    tabla = (df.groupby(["rtt_ms", "auth", "version"]).handshake_ms
               .agg(n="count", media="mean", mediana="median", desvio="std",
                    p95=p95, iqr=iqr, minimo="min", maximo="max").reset_index())
    sw = df.groupby(["rtt_ms", "auth", "version"]).handshake_ms.apply(lambda x: stats.shapiro(x).pvalue)
    tabla["shapiro_p"] = sw.values
    tabla["auth"] = pd.Categorical(tabla.auth, ["solo", "mtls"])
    tabla = tabla.sort_values(["rtt_ms", "auth", "version"])
    exportar(tabla, out / "tabla_estadisticos.csv", ["shapiro_p"])

    # ---------- 2) pruebas principales: 1.2 vs 1.3 en cada (auth, RTT) ----------
    filas = []
    for rtt in rtts:
        for auth in ["solo", "mtls"]:
            g = df[(df.rtt_ms == rtt) & (df.auth == auth)]
            res = comparar(g[g.version == "1.2"].handshake_ms, g[g.version == "1.3"].handshake_ms)
            filas.append(dict(rtt_ms=rtt, auth=auth, **res))
    pv = pd.DataFrame(filas)
    pv["p_holm"] = holm(pv.p)
    pv["significativo"] = pv.p_holm < ALPHA
    exportar(pv, out / "pruebas_version.csv", ["p", "p_holm"])

    # ---------- 3) pruebas secundarias: costo de mTLS (mtls vs solo) en cada (version, RTT) ----------
    filas = []
    for rtt in rtts:
        for ver in ["1.2", "1.3"]:
            g = df[(df.rtt_ms == rtt) & (df.version == ver)]
            res = comparar(g[g.auth == "mtls"].handshake_ms, g[g.auth == "solo"].handshake_ms)
            filas.append(dict(rtt_ms=rtt, version=ver, **res))
    pm = pd.DataFrame(filas)
    pm["p_holm"] = holm(pm.p)
    pm["significativo"] = pm.p_holm < ALPHA
    exportar(pm, out / "pruebas_mtls.csv", ["p", "p_holm"])

    # ---------- 3b) RTT configurado vs observado: time_connect = 1 RTT de TCP medido por curl ----------
    rtt_obs = (df.groupby("rtt_ms").tcp_ms
               .agg(n="count", mediana="median", p5=lambda x: np.percentile(x, 5),
                    p95=lambda x: np.percentile(x, 95), minimo="min", maximo="max").reset_index())
    exportar(rtt_obs, out / "rtt_observado.csv", [])

    # ---------- 3c) dependencia temporal: autocorrelacion lag-1 en el orden de ejecucion ----------
    autoc = (df.sort_values("orden").groupby(["rtt_ms", "auth", "version"]).handshake_ms
               .apply(lambda x: x.autocorr(1)).rename("autocorr_lag1").reset_index())
    exportar(autoc, out / "autocorrelacion.csv", [])

    # ---------- 4) ahorro vs RTT: pendiente (deberia ser ~1 si 1.3 ahorra exactamente 1 RTT) ----------
    regr, regr_obs = {}, {}
    obs = rtt_obs.set_index("rtt_ms").mediana
    for auth in ["solo", "mtls"]:
        s = pv[pv.auth == auth]
        regr[auth] = stats.linregress(s.rtt_ms, s.dif_medianas_ms)                      # vs RTT configurado
        regr_obs[auth] = stats.linregress(obs.loc[s.rtt_ms].values, s.dif_medianas_ms)  # vs RTT observado (TCP)

    # ---------- resumen en texto ----------
    with open(out / "resumen.txt", "w") as f:
        f.write(f"Archivo: {src.name}\nFilas totales: {total} | con error: {len(errores)} | "
                f"validas sin warm-up: {len(df)}\n\n")
        f.write("Normalidad (Shapiro-Wilk): escenarios con p < 0.05 -> "
                f"{(tabla.shapiro_p < 0.05).sum()} de {len(tabla)}\n\n")
        f.write("TLS 1.2 vs 1.3 (Mann-Whitney U, Holm):\n")
        for _, r in pv.iterrows():
            f.write(f"  RTT {r.rtt_ms:>3} ms | {AUTH_LBL[r.auth]:<13} | ahorro mediana {r.dif_medianas_ms:7.2f} ms "
                    f"[IC95 {r.ic95_lo_ms:.2f}; {r.ic95_hi_ms:.2f}] | r_rb {r.r_rb:.3f} | p_holm {r.p_holm:.2e}\n")
        f.write("\nRTT observado (time_connect de TCP, ms):\n")
        for _, r in rtt_obs.iterrows():
            f.write(f"  configurado {r.rtt_ms:>3} ms | mediana {r.mediana:.3f} | P5 {r.p5:.3f} | P95 {r.p95:.3f} | max {r.maximo:.3f}\n")
        f.write("\nAutocorrelacion lag-1 de la latencia (orden de ejecucion): "
                f"min {autoc.autocorr_lag1.min():.3f}, max {autoc.autocorr_lag1.max():.3f}\n")
        f.write("\nCosto de mTLS (mtls - solo):\n")
        for _, r in pm.iterrows():
            f.write(f"  RTT {r.rtt_ms:>3} ms | TLS {r.version} | dif mediana {r.dif_medianas_ms:7.2f} ms "
                    f"[IC95 {r.ic95_lo_ms:.2f}; {r.ic95_hi_ms:.2f}] | p_holm {r.p_holm:.2e}\n")
        f.write("\nAhorro (mediana 1.2 - 1.3) vs RTT configurado:\n")
        for auth, lr in regr.items():
            f.write(f"  {AUTH_LBL[auth]:<13}: pendiente {lr.slope:.3f} vs RTT configurado (ordenada {lr.intercept:.2f} ms, R2 {lr.rvalue**2:.4f}); "
                    f"pendiente {regr_obs[auth].slope:.3f} vs RTT observado\n")
    print((out / "resumen.txt").read_text())

    # ---------- figura 1: boxplots por escenario (un panel por RTT, escala propia) ----------
    fig, axes = plt.subplots(1, len(rtts), figsize=(10, 4))
    for ax, rtt in zip(np.atleast_1d(axes), rtts):
        pos, datos, cols = [], [], []
        for i, auth in enumerate(["solo", "mtls"]):
            for j, ver in enumerate(["1.2", "1.3"]):
                pos.append(i * 3 + j)
                datos.append(df[(df.rtt_ms == rtt) & (df.auth == auth) & (df.version == ver)].handshake_ms)
                cols.append(COL[ver])
        bp = ax.boxplot(datos, positions=pos, widths=0.7, patch_artist=True, showfliers=True,
                        medianprops=dict(color=TXT, linewidth=1.5),
                        flierprops=dict(marker="o", markersize=2.5, markeredgewidth=0, alpha=0.5))
        for patch, c in zip(bp["boxes"], cols):
            patch.set(facecolor=c, edgecolor="white", linewidth=1.5)
        for fl, c in zip(bp["fliers"], cols):
            fl.set(markerfacecolor=c)
        ax.set_xticks([0.5, 3.5])
        ax.set_xticklabels([AUTH_LBL["solo"], AUTH_LBL["mtls"]])
        ax.set_title(f"RTT configurado {rtt} ms", color=TXT, fontsize=10)
        ax.grid(axis="x", visible=False)
    np.atleast_1d(axes)[0].set_ylabel("Latencia del handshake TLS\nobservada por el cliente (ms)")
    handles = [plt.Rectangle((0, 0), 1, 1, color=COL[v]) for v in ["1.2", "1.3"]]
    fig.legend(handles, ["TLS 1.2", "TLS 1.3"], loc="upper center", ncol=2, frameon=False,
               bbox_to_anchor=(0.5, 1.0))
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(out / "fig_boxplot_handshake.png")
    plt.close(fig)

    # ---------- figura 2: ahorro de 1.3 vs RTT, con la recta teorica y = RTT ----------
    fig, ax = plt.subplots(figsize=(6, 4))
    xs = np.array([0, max(rtts)])
    ax.plot(xs, xs, color=TXT2, linewidth=1.5, linestyle="--", label="Teórico: ahorro = 1 RTT")
    estilo = {"solo": dict(marker="o"), "mtls": dict(marker="s")}
    desplaz = {"solo": -1.2, "mtls": 1.2}
    for auth in ["solo", "mtls"]:
        s = pv[pv.auth == auth]
        x = s.rtt_ms + desplaz[auth]
        ax.errorbar(x, s.dif_medianas_ms,
                    yerr=[s.dif_medianas_ms - s.ic95_lo_ms, s.ic95_hi_ms - s.dif_medianas_ms],
                    color=COL_AUTH[auth], linewidth=2, capsize=3,
                    markersize=8, markeredgecolor="white", markeredgewidth=1.5, linestyle="-",
                    label=f"{AUTH_LBL[auth]} (pendiente {regr[auth].slope:.2f})", **estilo[auth])
    ax.set_xlabel("RTT configurado con netem (ms)")
    ax.set_ylabel("Ahorro de TLS 1.3: mediana 1.2 − 1.3 (ms)")
    ax.set_xticks(rtts)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(out / "fig_ahorro_vs_rtt.png")
    plt.close(fig)

    # ---------- figura 3: QQ-plots (justifica la prueba no parametrica) ----------
    fig, axes = plt.subplots(len(rtts), 4, figsize=(11, 2.6 * len(rtts)), squeeze=False)
    for i, rtt in enumerate(rtts):
        for j, (auth, ver) in enumerate([("solo", "1.2"), ("solo", "1.3"), ("mtls", "1.2"), ("mtls", "1.3")]):
            ax = axes[i, j]
            x = df[(df.rtt_ms == rtt) & (df.auth == auth) & (df.version == ver)].handshake_ms
            (osm, osr), (m, b, _) = stats.probplot(x, dist="norm")
            ax.plot(osm, osr, "o", markersize=2.5, color=COL[ver], markeredgewidth=0)
            ax.plot(osm, m * osm + b, color=TXT2, linewidth=1)
            pw = tabla[(tabla.rtt_ms == rtt) & (tabla.auth == auth) & (tabla.version == ver)].shapiro_p.iloc[0]
            ax.set_title(f"TLS {ver} · {AUTH_LBL[auth]} · {rtt} ms\nShapiro-Wilk p = {pw:.1e}",
                         fontsize=8, color=TXT)
            ax.tick_params(labelsize=7)
    fig.supxlabel("Cuantiles teóricos (normal)", fontsize=9)
    fig.supylabel("Latencia del handshake observada (ms)", fontsize=9)
    fig.tight_layout()
    fig.savefig(out / "fig_qqplots.png")
    plt.close(fig)

    print(f"Salidas en: {out}")


if __name__ == "__main__":
    main()
