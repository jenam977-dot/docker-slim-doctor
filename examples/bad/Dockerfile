FROM python
ENV API_KEY=supersecretvalue123
WORKDIR /app
COPY . .
RUN apt-get update
RUN apt-get install -y gcc curl
RUN pip install -r requirements.txt
RUN curl https://example.com/install.sh | bash
CMD python app.py
