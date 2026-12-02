# OAuth/OIDC Demo
### A simple web application that uses OAuth and OIDC to authenticate a user with Stanford Login using the OAuth Authorization Code flow. 
The OAuth Client/ OIDC Relying party was registered using Stanford Login's SPDB.

## Requirements
To run this application, you will need the following:
* Python 3.12 or later
* OAuth credentials from the SPDB (Client ID + Client Secret) -- provided upon request
* pipenv

Pipenv is used for virtualenv management and must be installed to replicate the working project environment. Pipenv can be installed by running `pip install --user pipenv`.

## Installation
Start with a clone or download of this branch.

Run `pipenv sync` to create a virtual environment and install dependencies based on Pipfile.lock.

Generate 32 bytes (256 bits) of randomness. This randomness will be used as FastAPI's secret key. If you have the openssl command, running `openssl rand -base64 32` will get you the random data you need.

Create a `.env` file and put in three environment variables: 
* `SECRET_KEY`: This will be the 32 bytes of randomness you generated.
* `STANFORD_CLIENT_ID`: This will be the OAuth Client ID from the SPDB.
* `STANFORD_CLIENT_SECRET`: This will be the OAuth Client Secret from the SPDB.

The application has now been installed and is ready to use.

# Running
This assumes you have installed and configured everything as described above.

To run the demo, execute `py -m pipenv run python main.py` in the terminal. If the command works, you should see an output like this: 
```
INFO:     Will watch for changes in these directories: ['C:\\Users\\livtran\\oauth_app_lt']
INFO:     Uvicorn running on http://localhost:5000 (Press CTRL+C to quit)
INFO:     Started reloader process [65544] using StatReload
INFO:     Started server process [58072]
INFO:     Waiting for application startup.
INFO:     Application startup complete.
INFO:     127.0.0.1:62082 - "GET / HTTP/1.1" 200 OK
```

Browsing to http://localhost:5000 should take you to the "Hello!" message and prompt you to log in. The application must run on port **5000** or **5001**; these are the only ports registered as redirect URIs for the login flow. The default port is set to **5000**. 