FROM python:3.10-slim

# C++ engine aur packet analysis ke system packages
RUN apt-get update && apt-get install -y \
    build-essential \
    g++ \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Requirements pehle install karo (caching fast hogi)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Saara backend code copy karo
COPY . .

# Agar tumhara C++ engine compile hona hai (agar koi .cpp file hai to)
# Agar pre-compiled binary hai to ye line skip ho jayegi
RUN if [ -d "engine" ] && ls engine/*.cpp 1> /dev/null 2>&1; then g++ -O3 engine/*.cpp -o dpi_engine -lpcap; fi

# Render PORT environment variable automatically pass karta hai
ENV PORT=8000
EXPOSE 8000

# App start command (agar main file ka naam app.py hai to main:app ko app:app kar dena)
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT}"]