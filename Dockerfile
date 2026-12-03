FROM eclipse-temurin:21-jdk-alpine

WORKDIR /app

COPY lib ./lib
COPY src ./src
COPY web ./web

RUN mkdir -p out && javac -cp "lib/*" -d out $(find src -name "*.java")

EXPOSE 8080

CMD ["java", "-cp", "out:lib/*", "Main"]