.PHONY: test docker-test

test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m tests.test_lab

docker-test:
	docker compose run --rm lab
