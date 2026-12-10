FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir streamlit openai pandas streamlit-d3-network httpx ipwhois plotly scapy

COPY app.py .
COPY .streamlit /app/.streamlit

EXPOSE 8501

CMD ["streamlit", "run", "app.py", "--server.port=8501", "--server.address=0.0.0.0"]
