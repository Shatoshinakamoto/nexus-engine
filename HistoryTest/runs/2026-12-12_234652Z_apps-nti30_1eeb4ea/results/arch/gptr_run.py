"""NTI-30 smoke: GPT Researcher 0.17.0 writes a short report from one local document through NEXUS's
OpenAI-compatible API (loopback only; dummy key; web retrieval not used)."""
import asyncio, json, sys, time
from gpt_researcher import GPTResearcher

async def main():
    t0 = time.time()
    r = GPTResearcher(query="How many days does the 5,000 litre rainwater tank last in the dry season?",
                      report_type="research_report", report_source="local")
    await r.conduct_research()
    report = await r.write_report()
    out = {"seconds": round(time.time() - t0, 1), "report_chars": len(report), "mentions_33": "33" in report,
           "report": report}
    json.dump(out, open(sys.argv[1], "w"), indent=1)
    print(json.dumps({k: v for k, v in out.items() if k != "report"}))

asyncio.run(main())
