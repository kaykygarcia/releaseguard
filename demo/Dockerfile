FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 AS build
RUN apk add --no-cache gcc musl-dev
COPY hello.c .
RUN gcc -static -Os -o /hello hello.c

FROM scratch AS good
COPY --from=build /hello /hello
ENTRYPOINT ["/hello"]

# Package metadata only: Trivy reports lodash 4.17.20 as vulnerable, nothing executable is added.
FROM good AS vulnerable
COPY fixtures/lodash-package.json /app/node_modules/lodash/package.json
