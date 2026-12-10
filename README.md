# Earshot

Ask a statistics question out loud and get a short answer drawn from your own lecture material, with the lecture and page it came from. You can dictate or type one question at a time, or leave it listening while you study and it picks out the questions itself.

It is a study tool. It is not for exams, quizzes, or anything else where you are graded on what you know.

The lecture material is here only as an encrypted file, `course.bin`. It cannot be read without a key, and the class server gives that key only to people who enter the passcode.

## Use it

1. Open **https://albertyuk.github.io/earshot/** on your phone (Safari on iPhone, Chrome on Android).
2. Type the class passcode. The course lectures load by themselves and are saved on your phone.
3. Dictate or type a question, or tap **Start listening**.

To keep it on your home screen: Share, then **Add to Home Screen**.

## What to know before you use it

- **It listens only while the page is open and the screen is on.** A phone browser stops the microphone when you lock the phone or switch apps.
- **Tell the people around you before you start listening.** Recording people who do not know about it is against the law in Massachusetts and several other places, and many courses do not allow a class to be recorded without permission.
- **Where your words go.** Microphone audio goes through the class server to Deepgram, which turns it into text. Each question, with the few lecture passages that match it, goes through the class server to Anthropic, which writes the answer. The class server stores nothing. The passcode, the lectures once loaded, and your past answers stay on your phone.
- **Someone is paying.** Every minute of listening and every answer is billed to whoever runs the class server. Stop listening when you are done.

## Run it for your own class

The site needs a small server that holds two API keys, so that classmates only need a passcode. The server is one file, `server/worker.js`, and runs on a free Cloudflare account.

1. Get an API key from [Anthropic](https://platform.claude.com/) (answers) and one from [Deepgram](https://console.deepgram.com/) (transcription).
2. In the Cloudflare dashboard, open **Workers & Pages**, create a Worker from the Hello World starter, name it, and deploy it.
3. Choose **Edit code**, replace everything with the contents of `server/worker.js`, and deploy.
4. In the Worker's **Settings**, under **Variables and Secrets**, add:

   | Name | Type | Value |
   | --- | --- | --- |
   | `ANTHROPIC_KEY` | Secret | your Anthropic key |
   | `DEEPGRAM_KEY` | Secret | your Deepgram key |
   | `PASSCODE` | Secret | the passcode you will give your class |
   | `ALLOWED_ORIGIN` | Text | the address of your site, for example `https://yourname.github.io` |

5. Open `https://<your-worker-address>/health`. It should show `{"service":"earshot","ready":true}`.
6. Put the Worker's address in `config.json`: `{ "proxy": "https://<your-worker-address>" }`.
7. Set a spending limit on each key in its own console.

To cut everyone off, change `PASSCODE`. Anyone who has the passcode can spend your money, so give it only to people you trust, and change it if it gets around.

With no `proxy` in `config.json`, the site still works: it asks each person for their own Anthropic and Deepgram keys, which stay on their device.

## The course file

A course file is a JSON list: one `meta` record naming the course, then one `doc` record per lecture with its pages as text.

To publish one with the site so that it loads by itself after the passcode:

```
node tools/seal-course.mjs "My course file.json"
```

That writes `course.bin` and names it in `config.json`; commit both. `course.bin` is the course encrypted with AES-256-GCM under a one-off key, and that key is locked with the class server's public key. Only the class server can unlock it, and it does so only for someone who sends the passcode. Never commit the course file itself.

The class server works its key out from its two API keys. If you change either API key, run the command again, or new phones will not be able to open the course. Changing the passcode needs nothing.

Without a published course, people can load a course file by hand or add their own PDF, PowerPoint, Word or text files in the app; those are read on the phone and never uploaded. Check your course's rules before sharing its materials with anyone.
