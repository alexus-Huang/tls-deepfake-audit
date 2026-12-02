from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

CSV_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "results"
    / "runs_summary.csv"
)


def main() -> None:
    df = pd.read_csv(CSV_PATH)
    tls12 = df[df["tls12"] == True]

    summary = (
        tls12.groupby("timeout_s")["seconds"]
        .agg(fastest="min", slowest="max")
        .reset_index()
        .sort_values("timeout_s")
    )

    x = np.arange(len(summary))
    width = 0.36

    fig, ax = plt.subplots(figsize=(8.5, 5))
    bars_fast = ax.bar(
        x - width / 2,
        summary["fastest"],
        width=width,
        label="Fastest (min)",
    )
    bars_slow = ax.bar(
        x + width / 2,
        summary["slowest"],
        width=width,
        label="Slowest (max)",
    )

    for b in bars_fast:
        h = b.get_height()
        ax.text(
            b.get_x() + b.get_width() / 2,
            h + 6.0,
            f"{h:.2f}s",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )
    for b in bars_slow:
        h = b.get_height()
        ax.text(
            b.get_x() + b.get_width() / 2,
            h + 6.0,
            f"{h:.2f}s",
            ha="center",
            va="bottom",
            fontsize=8.5,
        )

    ax.set_title("TLS 1.2 Fastest vs. Slowest Runtime by Timeout")
    ax.set_xlabel("Timeout Setting")
    ax.set_ylabel("Runtime (seconds)")
    ax.set_xticks(x)
    ax.set_xticklabels([f"{int(t)}s" for t in summary["timeout_s"]])
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    plt.savefig("tls12_fastest_slowest_matplotlib.png", dpi=150)
    plt.show()

if __name__ == "__main__":
    main()