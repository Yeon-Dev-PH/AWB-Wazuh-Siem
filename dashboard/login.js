(function () {

    // ========================================
    // HELPER FUNCTION
    // ========================================

    var $ = function (s) {
        return document.querySelector(s);
    };


    // ========================================
    // THEME INITIALIZATION
    // ========================================

    try {
        document.documentElement.dataset.theme =
            localStorage.getItem('awb-theme') || 'light';
    } catch (e) { }


    // ========================================
    // SHOW / HIDE PASSWORD
    // ========================================

    $('#eye').onclick = function () {

        var p = $('#pw');
        var show = p.type === 'password';

        p.type = show ? 'text' : 'password';

        $('#eye').setAttribute(
            'aria-label',
            show ? 'Hide password' : 'Show password'
        );

    };


    // ========================================
    // LOGIN FORM SUBMISSION
    // ========================================

    $('#f').onsubmit = async function (e) {

        e.preventDefault();

        var b = $('#go');

        $('#err').textContent = '';


        // Validate username and password

        if (!$('#u').value.trim() || !$('#pw').value) {

            $('#err').textContent =
                'Enter your username and password.';

            return;
        }


        // Disable button during login

        b.disabled = true;
        b.textContent = 'Signing in...';


        // ========================================
        // SEND LOGIN REQUEST TO SERVER
        // ========================================

        try {

            var r = await fetch('/api/login', {

                method: 'POST',

                headers: {
                    'Content-Type': 'application/json',
                    'X-AWB': '1'
                },

                body: JSON.stringify({

                    user: $('#u').value.trim(),
                    password: $('#pw').value

                })

            });


            // Parse server response

            var j = await r.json().catch(function () {
                return {};
            });


            // ========================================
            // HANDLE LOGIN RESPONSE
            // ========================================

            if (r.ok) {

                location.replace('/');
                return;

            }


            // Login failed

            $('#err').textContent =
                j.error || 'Sign in failed.';

            $('#pw').value = '';
            $('#pw').focus();


        } catch (x) {

            // Server connection error

            $('#err').textContent =
                'Cannot reach the server. Try again.';

        }


        // ========================================
        // RESTORE SIGN-IN BUTTON
        // ========================================

        b.disabled = false;
        b.textContent = 'Sign in';

    };

})();
