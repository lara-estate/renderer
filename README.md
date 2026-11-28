<<<<<<< HEAD
# renderer
=======
# Lara Estate renderer

A small GitHub Actions worker for [Lara Estate](https://lara-estate.github.io/). It opens a customer's own public website in a real browser (Playwright), waits for the scripts to build the page, and sends each rendered page to the Lara Estate server so Lara can learn sites that are built with JavaScript.

- Reads only public pages on the address the customer gave, honours `robots.txt`, never logs in.
- Started by the server with `workflow_dispatch`; no secrets are passed as inputs. The worker signs its calls with an HMAC of the job id using the repository secret `RENDER_KEY`.
>>>>>>> 307550e (Renderer worker)
