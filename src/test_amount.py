"""test_amount.py - KAN-59: tests for the number reader in extractor.py. No model needed.
Run from src/:  python test_amount.py"""

from extractor import parse_amount, agree_amount

CASES = [
    ("send 5000 to zain", 5000),
    ("transfer 25,000 to ali", 25000),
    ("send 25k to ali", 25000),
    ("zain ko 50 hazaar bhej do", 50000),
    ("zain ko pachas hazaar bhej do", 50000),
    ("ali ko 1 lakh de do", 100000),
    ("ali ko ek lakh bhej do", 100000),
    ("ali ko 2 lakh 50 hazaar bhejo", 250000),
    ("ali ko do hazaar bhej do", 2000),            # "do" = two here
    ("ali ko bhej do 5000", 5000),                 # "do" = give here
    ("ali ko teen sau bhej do", 300),
    ("send twenty five thousand to ali", 25000),
    ("send two thousand five hundred to ali", 2500),
    ("زین کو پچاس ہزار بھیج دو", 50000),
    ("علی کو پچیس ہزار بھیجیں", 25000),
    ("زین کو ۵۰۰۰ روپے بھیج دو", 5000),
    ("mehak ko paise transfer karo", None),         # no number
    ("send money to zain, do it now", None),        # "do" alone is not a number
    ("send 5000 to zain and 90000 to ali", None),   # two numbers = unclear
    ("transfer 0 to ali", None),
    ("", None),
]

passed = 0
for text, want in CASES:
    got = parse_amount(text)
    ok = got == want
    passed += ok
    print(f"{'PASS' if ok else 'FAIL'} {text!r} -> {got} (want {want})")

for label, model, code, want in [("model and code agree", 5000, 5000, 5000),
                                 ("model says more than the sentence", 90000, 5000, None),
                                 ("model invents an amount", 5000, None, None),
                                 ("model forgot the amount", None, 5000, None)]:
    ok = agree_amount(model, code) == want
    passed += ok
    print(f"{'PASS' if ok else 'FAIL'} agree_amount: {label}")

total = len(CASES) + 4
print(f"\n{passed}/{total} passed")
raise SystemExit(0 if passed == total else 1)
