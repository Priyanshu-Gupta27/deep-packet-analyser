FROM python:3.10-slim

# C++ engine aur dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    g++ \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Requirements install karo
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Saara code copy karo (app folder bhi copy ho jayega)
COPY . .

# Agar C++ code compile karna ho
RUN if [ -d "engine" ] && ls engine/*.cpp 1> /dev/null 2>&1; then g++ -O3 engine/*.cpp -o dpi_engine -lpcap; fi

# Render PORT pass karta hai
ENV PORT=8000
EXPOSE 8000

# ⚠️ Yaha dhyan do: app.main:app kiya hai kyunki main.py 'app' folder me hai
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT}"]