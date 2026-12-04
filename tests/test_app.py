import re
import unittest

import final_codio


class FlaskRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        final_codio.app.config.update(
            SQLALCHEMY_DATABASE_URI='sqlite://',
            WTF_CSRF_ENABLED=False,
            TESTING=True,
        )
        cls.client = final_codio.app.test_client()
        with final_codio.app.app_context():
            final_codio.db.create_all()

    def setUp(self):
        with final_codio.app.app_context():
            final_codio.db.session.remove()
            final_codio.db.drop_all()
            final_codio.db.create_all()

    @classmethod
    def tearDownClass(cls):
        with final_codio.app.app_context():
            final_codio.db.session.remove()
            final_codio.db.drop_all()

    def register(self, username='alice', password='correct horse battery staple'):
        return self.client.post(
            '/register',
            data={'username': username, 'password': password},
        )

    def test_login_page_is_available(self):
        response = self.client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'name="username"', response.data)

    def test_registration_stores_password_hash(self):
        response = self.register()
        self.assertEqual(response.status_code, 302)

        with final_codio.app.app_context():
            user = final_codio.User.query.filter_by(name='alice').first()
            self.assertIsNotNone(user)
            self.assertNotEqual(user.password_hash, 'correct horse battery staple')
            self.assertTrue(user.check_password('correct horse battery staple'))

    def test_registration_rejects_short_password(self):
        response = self.register(password='short')
        self.assertEqual(response.status_code, 400)

    def test_registration_rejects_duplicate_username(self):
        self.register()
        response = self.register()
        self.assertEqual(response.status_code, 409)

    def test_login_uses_registered_credentials_and_creates_session(self):
        self.register()
        response = self.client.post(
            '/',
            data={'username': 'alice', 'password': 'correct horse battery staple'},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], '/dashboard')
        self.assertEqual(self.client.get('/dashboard').status_code, 200)

    def test_invalid_and_injection_like_credentials_do_not_authenticate(self):
        response = self.client.post(
            '/',
            data={'username': "' OR 1=1 --", 'password': 'not-a-real-password'},
        )
        self.assertEqual(response.status_code, 401)

    def test_dashboard_requires_login(self):
        response = self.client.get('/dashboard')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers['Location'], '/')

    def test_logout_clears_session(self):
        self.register()
        self.client.post(
            '/',
            data={'username': 'alice', 'password': 'correct horse battery staple'},
        )
        response = self.client.post('/logout')
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get('/dashboard').headers['Location'], '/')

    def test_detector_requires_login_then_blocks_injection(self):
        self.register()
        self.client.post(
            '/',
            data={'username': 'alice', 'password': 'correct horse battery staple'},
        )
        response = self.client.post(
            '/detect', data={'query': "' OR 1=1 --"}
        )
        self.assertEqual(response.status_code, 403)

    def test_csrf_protection_rejects_missing_token(self):
        final_codio.app.config['WTF_CSRF_ENABLED'] = True
        try:
            response = self.client.post(
                '/register',
                data={'username': 'alice', 'password': 'correct horse battery staple'},
            )
        finally:
            final_codio.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(response.status_code, 400)

    def test_registration_accepts_valid_csrf_token(self):
        final_codio.app.config['WTF_CSRF_ENABLED'] = True
        try:
            page = self.client.get('/register')
            token = re.search(
                rb'name="csrf_token" value="([^"]+)"', page.data
            ).group(1).decode()
            response = self.client.post(
                '/register',
                data={
                    'csrf_token': token,
                    'username': 'alice',
                    'password': 'correct horse battery staple',
                },
            )
        finally:
            final_codio.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(response.status_code, 302)


if __name__ == '__main__':
    unittest.main()
