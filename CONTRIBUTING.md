# Contributing to SketchCheck

Contributions that improve static detection accuracy, reduce false positives, or improve plain-English explanations are welcome!

## Rules
- Never execute inspected files in any analyzer or test.
- Keep core analysis zero-dependency (Python stdlib only).
- Add unit tests for every new detection rule or bug fix.

## Running Tests
```bash
python -m unittest discover -s tests -v
```
