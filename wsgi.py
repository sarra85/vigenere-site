# name=wsgi.py
# Exemple WSGI pour PythonAnywhere (expose 'application')
import os
from app import app as flask_app

project_dir = os.path.dirname(os.path.abspath(__file__))
if project_dir not in os.sys.path:
    os.sys.path.insert(0, project_dir)

application = flask_app