.PHONY: test demo clean
test:
	python -m pytest -q
demo:
	python -m tests.make_demo && python -m god_hand.cli run --config-root configs --workload research_nested --source replay --replay-file demo/events.jsonl --mode recommend --forensics demo/forensics.jsonl && python -m god_hand.cli verify demo/forensics.jsonl
clean:
	rm -rf demo .pytest_cache
