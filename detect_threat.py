#!/usr/bin/env python3
"""Check a video for violence from the command line.

Usage: python detect_threat.py clip.mp4 [threshold]
"""
import sys

from ai_engine.cctv_ai_pipeline import CCTVThreatEngine


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    r = CCTVThreatEngine().analyze_video(sys.argv[1], float(sys.argv[2]) if len(sys.argv) > 2 else 0.5)
    print(f"\n{r['label']}  peak score {r['rawScore']:.2f} (threshold {r['threshold']:.2f})  {r['threatType']}")
    for w in r["timeline"]:
        print(f"  {w['start']:6.1f}s - {w['end']:6.1f}s  {w['score']:.2f} {'#' * round(w['score'] * 30)}")


if __name__ == "__main__":
    main()
