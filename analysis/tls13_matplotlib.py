from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd
CSV_PATH = Path("results\\runs_summary.csv")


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
    tls13_df["run_num"] = tls13_df.index + 1

    fig, ax = plt.subplots(figsize=(11, 5.5))

    for timeout_val, grp in tls13_df.groupby("timeout_s"):
        ax.plot(
            grp["run_num"],
            grp["seconds"],
            marker="o",
            linestyle="-",
            alpha=0.85,
            label=f"timeout_s = {timeout_val}s",
        )

    fastest = tls13_df.loc[tls13_df["seconds"].idxmin()]
    slowest = tls13_df.loc[tls13_df["seconds"].idxmax()]

    ax.scatter(
        [fastest["run_num"]],
        [fastest["seconds"]],
        color="green",
        s=120,
        zorder=5,
        label=f"Fastest ({fastest['seconds']:.2f}s @ run #{fastest['run_num']})",
    )
    ax.scatter(
        [slowest["run_num"]],
        [slowest["seconds"]],
        color="red",
        s=120,
        zorder=5,
        label=f"Slowest ({slowest['seconds']:.2f}s @ run #{slowest['run_num']})",
    )

    ax.annotate(
        f"Fastest: {fastest['seconds']:.2f}s ({fastest['run']})",
        xy=(fastest["run_num"], fastest["seconds"]),
        xytext=(0, -22),
        textcoords="offset points",
        ha="center",
        fontsize=8,
    )
    ax.annotate(
        f"Slowest: {slowest['seconds']:.2f}s ({slowest['run']})",
        xy=(slowest["run_num"], slowest["seconds"]),
        xytext=(0, 10),
        textcoords="offset points",
        ha="center",
        fontsize=8,
    )

    ax.set_title("TLS 1.3 Runtime Progression (First to Most Recent)")
    ax.set_xlabel("Run Number (Chronological)")
    ax.set_ylabel("Runtime (seconds)")
    ax.legend()
    ax.grid(True, linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig("tls13_progression_matplotlib.png", dpi=150)
    plt.show()


if __name__ == "__main__":
    main()