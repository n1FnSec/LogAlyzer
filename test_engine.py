"""Headless smoke test for the parsing + analysis engine (no GUI needed)."""
from analyzer import ingest, analyze
from parsers import format_label

ALL_OK = True
for f in ["samples/sample_access.log", "samples/sample_syslog.log"]:
    records, meta = ingest(f)
    res = analyze(records)
    print("=" * 64)
    print(f"  {f}")
    print(f"  parsed {meta['parsed_lines']}/{meta['total_lines']} lines")
    if meta["unparsed_count"]:
        print(f"  !! {meta['unparsed_count']} unparsed lines (samples below)")
        for ln, txt in meta["unparsed"][:5]:
            print(f"     L{ln}: {txt[:80]}")
        ALL_OK = False
    print(f"  formats : { {format_label(k): v for k, v in res['by_format'].items()} }")
    print(f"  levels  : {res['levels']}")
    print(f"  error_rate: {res['error_rate']*100:.1f}%  errors={res['errors']} warns={res['warns']}")
    print(f"  status  : {dict(list(res['status'].items()))}")
    print(f"  top_ips : {res['top_ips'][:4]}")
    print(f"  latency : {res['latency']}")
    print(f"  series  : {len(res['series'])} buckets")

assert ALL_OK, "some lines failed to parse"
print("\nALL GOOD: every sample line parsed and analyzed.")
