.PHONY: install test lint demo bench ui serve evidence

install:
	pip install -r requirements.txt
	pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check .
	ruff format --check .

demo:
	sparring demo

bench:
	sparring bench

ui:
	streamlit run streamlit_app.py

serve:
	sparring serve

evidence:
	sh scripts/evidence.sh
