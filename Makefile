# 一条命令跑完全部检查，和 CI 用的是同一套
.PHONY: test kernel pair outlet matrix redline cifail
test: kernel pair outlet matrix redline cifail

kernel:
	python3 -m unittest discover -s patchspec/tests

pair:
	cd bytepin && python3 tests/run_tests.py

# 出口层自己的回归：P0/P1 三个缺陷的护栏 + 真语料上的出口行为
outlet:
	cd patcheck && python3 -m unittest discover -s tests

matrix:
	python3 tools/run_matrix.py

redline:
	@if grep -rnE "def (find_hits|run_check|parse_pattern|apply_spec)" patcheck/; then \
		echo "patcheck/ 里出现了判定实现：第四份内核，拒绝" >&2; exit 1; \
	else echo "redline clean"; fi

# 反向用例：目标坏掉时必须以非零退出，否则 CI 是摆设
cifail:
	@cd A-line/corpus && python3 ../../patchspec/patchspec.py check minicheck.spec.json \
		--target v2b-gcc-O1.so --ignore-hash > /dev/null 2>&1; \
		rc=$$?; echo "drifted rc=$$rc"; test $$rc -eq 1 || exit 1
	@cd A-line/corpus && python3 ../../patchspec/patchspec.py check minicheck.spec.json \
		--target v2-gcc-O0.so --ignore-hash > /dev/null 2>&1; \
		rc=$$?; echo "lost rc=$$rc"; test $$rc -eq 2 || exit 1
	@cd A-line/corpus && python3 ../../patchspec/patchspec.py check minicheck.spec.json \
		--target v2b-gcc-O1.so > /dev/null 2>&1; \
		rc=$$?; echo "hash-gate rc=$$rc"; test $$rc -eq 3 || exit 1
