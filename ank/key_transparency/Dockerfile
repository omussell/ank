FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /ank-kt ./key_transparency

FROM scratch
COPY --from=build /ank-kt /ank-kt
ENTRYPOINT ["/ank-kt"]