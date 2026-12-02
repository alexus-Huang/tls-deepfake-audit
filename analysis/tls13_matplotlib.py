from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd

CSV_PATH = Path(__file__).resolve().parent.parent / "data" / "results" / "runs_summary.csv"


def main() -> None:
    df = pd.read_csv(CSV_PATH)
    df["timestamp"] = pd.to_datetime(
        df["run"].str.slice(0, 15), format="%Y%m%d-%H%M%S", errors="coerce"
    )
    tls13_df = (
        df[df["tls12"] == False]
        .sort_values("timestamp", na_position="last")
        .reset_index(drop=True)
    )

    # Number runs separately within each timeout_s group (1, 2, 3, ... per timeout)
    tls13_df["timeout_run_num"] = tls13_df.groupby("timeout_s").cumcount() + 1

    fig, ax = plt.subplots(figsize=(11, 5.5))

    for timeout_val, grp in tls13_df.groupby("timeout_s"):
        grp = grp.sort_values("timeout_run_num")
        ax.plot(
            grp["timeout_run_num"],
            grp["seconds"],
            marker="o",
            linestyle="-",
            alpha=0.85,
            label=f"timeout_s = {timeout_val}s (n={len(grp)})",
        )

    fastest = tls13_df.loc[tls13_df["seconds"].idxmin()]
    slowest = tls13_df.loc[tls13_df["seconds"].idxmax()]

    ax.scatter(
        [fastest["timeout_run_num"]],
        [fastest["seconds"]],
        color="green",
        s=120,
        zorder=5,
        label=f"Fastest ({fastest['seconds']:.2f}s @ {fastest['timeout_s']}s run #{fastest['timeout_run_num']})",
    )
    ax.scatter(
        [slowest["timeout_run_num"]],
        [slowest["seconds"]],
        color="red",
        s=120,
        zorder=5,
        label=f"Slowest ({slowest['seconds']:.2f}s @ {slowest['timeout_s']}s run #{slowest['timeout_run_num']})",
    )

    ax.annotate(
        f"Fastest: {fastest['seconds']:.2f}s ({fastest['run']}, {fastest['timeout_s']}s #{fastest['timeout_run_num']})",
        xy=(fastest["timeout_run_num"], fastest["seconds"]),
        xytext=(12, -16),
        textcoords="offset points",
        ha="left",
        fontsize=8,
    )
    ax.annotate(
        f"Slowest: {slowest['seconds']:.2f}s ({slowest['run']}, {slowest['timeout_s']}s #{slowest['timeout_run_num']})",
        xy=(slowest["timeout_run_num"], slowest["seconds"]),
        xytext=(12, 6),
        textcoords="offset points",
        ha="left",
        fontsize=8,
    )

    ax.set_title("TLS 1.3 Runtime Progression by Timeout (Per-Timeout Run #)")
    ax.set_xlabel("Run Number Within Each Timeout (1 = First Run for That Timeout)")
    ax.set_ylabel("Runtime (seconds)")
    ax.legend()
    ax.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig("tls13_progression_matplotlib.png", dpi=150)
    plt.show()


if __name__ == "__main__":
    main()