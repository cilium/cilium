.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _community_moderation:

********************
Community moderation
********************

Committers in the Cilium project aim to make shared community spaces welcoming for all contributors
who abide by the `Code of Conduct <https://github.com/cilium/cilium/blob/main/CODE_OF_CONDUCT.md>`_
and other community policies (including `Generative AI Usage Policy
<https://github.com/cilium/community/blob/main/AI-POLICY.md>`_). The project-wide code of conduct
process is `documented in the project GOVERNANCE.md documentation
<https://github.com/cilium/community/blob/main/GOVERNANCE.md#code-of-conduct>`_.

Reporting violations
====================

If you observe behavior that you believe violates the community policies, report the activity using
one of the following mechanisms:

* GitHub interface: Using the "..." breadcrumbs link at the top of a PR description or comment,
  click "Report". Choose the report reason "Report to repository admins". See `Reporting an issue or
  pull request
  <https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam#reporting-an-issue-or-pull-request>`_
  in the GitHub documentation for more details.

* Email ``conduct@cilium.io``

* Committers: Open a thread directly in the committer Slack channel

Moderation guidelines
=====================

The following table provides general moderation guidelines, but this is not a strict policy.
Moderation decisions are up to the discretion of the moderation team.

.. list-table::
   :header-rows: 1
   :widths: 30 40 40

   * - Behavior
     - Moderation process
     - Consequences
   * - Initial violation of Generative AI Policy
     - Moderation team member or reviewer to provide contributor with guidance of expectations.
     - Verbal warning based on `PR template completion template
       <https://github.com/cilium/cilium/blob/main/contrib/replies/complete-template.md>`_.
   * - Initial violation of Code of Conduct
     - Moderation team to assess context and provide any necessary mediation.
     - Verbal warning; further enforcement at the discretion of moderation team.
   * - Submitting purely machine-generated submissions without prior endorsement
       from committers
     - Moderation team to investigate user authenticity; Close submissions using `inauthentic submission template
       <https://github.com/cilium/cilium/blob/main/contrib/replies/inauthentic-submission.txt>`_.
     - Ban GitHub user for one week.
   * - Attempted compromise of repositories;
       Misrepresenting origin of contributions;
       Persistent violation of project policies
     - Moderation team to assess context. Timely enforcement to prevent further violations.
     - Permanent ban, subject to appeal.
