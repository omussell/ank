FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /ank-server ./server

FROM scratch
COPY --from=build /ank-server /ank-server
ENTRYPOINT ["/ank-server"]