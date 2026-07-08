# syntax=docker/dockerfile:1

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY src/FakeOidc/FakeOidc.csproj src/FakeOidc/
RUN dotnet restore src/FakeOidc/FakeOidc.csproj

COPY src/FakeOidc/ src/FakeOidc/
RUN dotnet publish src/FakeOidc/FakeOidc.csproj -c Release -o /app --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

COPY --from=build /app .

ENV ASPNETCORE_HTTP_PORTS=5000
EXPOSE 5000

USER $APP_UID

ENTRYPOINT ["dotnet", "FakeOidc.dll"]
