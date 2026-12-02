# Mira Estate renderer
Reads websites that build their pages with JavaScript, in a real browser (Playwright, Chromium sandbox on), for the Mira Estate server.
Started only by the Mira Estate server, with a job id; the worker asks the server for the site and proves itself with an HMAC of the job id.
It honours robots.txt, never logs in, never clicks menus, reads only public addresses (private and cloud-internal networks are
refused in the code and firewalled for the crawler user), and logs counts only.
