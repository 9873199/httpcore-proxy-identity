# Independent reproduction

Product source is the exact frozen replay-source, with SHA-256 manifest. No changes made to model source.

43 independently rerun targeted regression tests passed. First regression attempt exited before execution due to pytest-asyncio fixture-scope warning; explicit scope corrected only the evaluator command. No external proxy was contacted.

6 tests: 3 pass and 3 assertion failures covering sync exception, async exception and trace for a reflected synthetic proxy credential. Positive controls confirm separate tenant connections, stripped inner proxy auth, and no body replay.

Run the argv and cwd in regression-r2/result.json for regression, or contract-r1/result.json for independent checks. Use the locked dependency list in requirements-lock.txt. Windows, Python 3.14.3; all working files and fixture output stay under the supplied cache directory.

The assertions report observed product defects; an expected failing independent assertion is not an evaluator infrastructure failure. Raw terminal output is preserved.
