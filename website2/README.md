# Screenshot Exact Match

Implement exactly the screenshot and nothing else

This project was built with [Lovable](https://lovable.dev).

## Build with Lovable

Continue developing this project in the [Lovable editor](https://lovable.dev/projects/7febd95b-9aaa-45f3-95c9-c915e3f57745).

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: every change made in Lovable is committed straight to this repository.
- **Full ownership**: this code is yours. Push to `main` on GitHub and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```

## Playground analysis API

The Playground reads files locally and stays in a local-only state until an analysis endpoint is configured. It does not simulate analysis results.

To connect the existing Kimiko FastAPI service, start it from the repository root:

```sh
uvicorn api.app:app --reload
```

Then set the endpoint in `website2/.env` (see `.env.example`) and restart the frontend:

```sh
VITE_KIMIKO_ANALYSIS_URL=http://127.0.0.1:8000/api/analyze
```

Selecting a file never uploads it. The request is sent only when **Analyze source** is used.
