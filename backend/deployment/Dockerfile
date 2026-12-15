FROM python:3.12-slim

WORKDIR /app

ENV PYTHONPATH=/app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY ui ./ui
COPY streamlit_app.py .

EXPOSE 8000
EXPOSE 8501

CMD ["uvicorn", "backend.api.main:app", "--host", "0.0.0.0", "--port", "8000"]