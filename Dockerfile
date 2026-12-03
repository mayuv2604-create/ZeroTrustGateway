FROM eclipse-temurin:21-jdk-alpine

WORKDIR /app

COPY src ./src
COPY web ./web

RUN mkdir -p out && javac -d out src/Main.java src/gateway/*.java src/telemetry/*.java src/vault/*.java

EXPOSE 8080

CMD ["java", "-cp", "out", "Main"]