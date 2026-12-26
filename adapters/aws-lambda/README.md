# Container hosting notes

The repository provides a Dockerfile for the `sweeproute-cloud-server` Axum binary. It does not include an AWS Lambda or Azure Functions adapter, nor a `PolicySigner`/KMS integration. Container hosting on services such as AWS App Runner, ECS, or Azure Container Apps is a deployment option, not a deployment verified by this repository. Supply the server's required environment settings (`DATABASE_URL`, `ADMIN_API_TOKEN`, and a distinct `API_AUTH_TOKEN`) through the hosting platform's secret store.
