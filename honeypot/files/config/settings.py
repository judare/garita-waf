import os

DEBUG = False
ALLOWED_HOSTS = ["{{host}}"]
SECRET_KEY = "{{mixed django 50}}"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.mysql",
        "NAME": "app_prod",
        "USER": "app",
        "PASSWORD": os.environ.get("DB_PASSWORD", "{{key db 14}}"),
        "HOST": "10.0.{{number net 20}}.{{number db_host 200 10}}",
        "PORT": "3306",
    }
}

API_KEY = "{{key api 26}}"
