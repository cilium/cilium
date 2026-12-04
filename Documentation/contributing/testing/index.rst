.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _testing_guide:

Testing
-------

Run tests locally before submitting a change. Start with the smallest test
that exercises your change. Add unit tests for new behavior and use integration
or end-to-end tests when you need to verify how components work together.
The guides below show how to run each test suite and explain how Cilium uses
it in CI.

Testing locally
~~~~~~~~~~~~~~~~

Run the commands below from the repository root. See :ref:`dev_env` for tool
requirements and setup.

#. For a Go change, test the package you edited. For example:

   .. code-block:: shell-session

      $ go test ./pkg/labels

   To run unit tests across the repository, use ``go test ./...``. Plain
   ``go test`` skips privileged tests by default. For tests that need elevated
   privileges or services such as etcd, see :ref:`integration_testing`.
#. Run ``make lint`` to check Go code before opening a pull request.
#. If the change needs a running Kubernetes cluster to verify it, use a local
   ``kind`` cluster and run ``cilium connectivity test`` as described in
   :ref:`testsuite`.

.. _testing_root:

Test suites and CI
~~~~~~~~~~~~~~~~~~

.. toctree::
   :maxdepth: 2
   :glob:

   ci
   e2e
   e2e_legacy
   scalability
   unit
   bpf

The best way to get help if you get stuck is to ask a question on the `Cilium
Slack`_. With Cilium contributors across the globe, there is almost always
someone available to help.
