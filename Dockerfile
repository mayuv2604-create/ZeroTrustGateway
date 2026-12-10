# Stage 1: Compile Java bytecode in a full JDK image
FROM eclipse-temurin:21-jdk-alpine AS builder

WORKDIR /build

COPY lib ./lib
COPY src ./src

RUN mkdir -p out && javac -cp "lib/*" -d out $(find src -name "*.java")

# Stage 2: Minimal non-root JRE runtime image
FROM eclipse-temurin:21-jre-alpine

# Create dedicated non-root system user and group (UID/GID 10001)
RUN addgroup -g 10001 -S ztg && adduser -u 10001 -S -G ztg ztg

WORKDIR /app

# Copy compiled classes, dependencies, and static web assets owned by non-root user
COPY --from=builder --chown=10001:10001 /build/out ./out
COPY --chown=10001:10001 lib ./lib
COPY --chown=10001:10001 web ./web

# Keep /app writable by 10001:10001 so local file-storage fallback works when DATABASE_URL is unset
RUN chown 10001:10001 /app

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/health >/dev/null 2>&1 || wget -qO- http://127.0.0.1:8080/api/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["java", "-XX:+UseContainerSupport", "-XX:MaxRAMPercentage=75.0", "-cp", "out:lib/*", "Main"]