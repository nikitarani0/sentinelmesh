# SentinelMesh Voice

### AI Reasons. Security Policy Decides.

**A voice-driven, policy-enforced cloud access management system powered by Google Gemini Live.**

SentinelMesh Voice is an AI-powered cloud access desk that allows engineers to request temporary cloud permissions through natural voice conversations.

Instead of navigating IAM consoles, raising tickets, or waiting for administrators, engineers can simply speak their access requirements in English, Hindi, or Hinglish.

Google Gemini Live interprets the request and translates it into structured tool calls. A deterministic Python policy engine independently validates every request before any cloud permission is modified.

**The fundamental principle: AI can understand and recommend. Only security policy can authorize.**

---

## 🚀 Live Demo

**Try SentinelMesh Voice:**
[https://sentinelmesh-voice-1035774079606.us-central1.run.app/](https://sentinelmesh-voice-1035774079606.us-central1.run.app/)

1. Open the application in Google Chrome.
2. Sign in using your Google account.
3. Grant microphone permissions.
4. Select a sample request or speak naturally.
5. Observe the policy decision and its explanation.

**Source Code:**
[https://github.com/nikitarani0/sentinelmesh](https://github.com/nikitarani0/sentinelmesh)

---

## 🎯 The Problem

Traditional cloud access management often involves:

- Manual access requests through ticketing systems.
- Administrative dependencies for routine permission changes.
- Excessive standing privileges that remain active indefinitely.
- Delayed access provisioning that affects engineering productivity.
- Inadequate visibility into who granted access, why, and for how long.

Voice-based AI agents offer a faster alternative, but introducing an LLM directly into permission management creates serious security concerns.

A misinterpreted request, prompt injection, or hallucinated tool argument could result in unauthorized privilege escalation.

SentinelMesh addresses this by separating **AI reasoning from security authorization**.

## 💡 How SentinelMesh Works

An engineer can make a request such as:

> "Mere teammate ko finance dataset ka read access 2 ghante ke liye dedo."

Gemini Live interprets the request, extracts the required parameters, and invokes the appropriate tool.

The SentinelMesh control plane independently evaluates the request against deterministic security policies.

Every request results in one of three outcomes:

| Decision          | Description                                                      |
| ----------------- | ---------------------------------------------------------------- |
| ALLOW             | Request satisfies all security policies and can proceed.         |
| DENY              | Request violates a security rule or contains invalid parameters. |
| APPROVAL_REQUIRED | Request requires authorization from an independent approver.     |

The voice agent communicates the outcome in the speaker's language, while the control plane records the decision in the audit history.

---

## 🏗️ Architecture

```mermaid
flowchart TD
    A[Engineer] --> B[React Voice Interface]
    B --> C[Firebase Authentication]
    B --> D[Gemini Live Agent]

    D --> E[Google ADK Tool Calls]
    E --> F[SentinelMesh Control Plane]

    F --> G[Deterministic Policy Engine]

    G --> H{Policy Decision}

    H -->|ALLOW| I[Short-Lived Token]
    H -->|DENY| J[Reject Request]
    H -->|APPROVAL_REQUIRED| K[Independent Approval]

    K --> F

    I --> L[Single-Purpose Executor]
    L --> M[Google Cloud IAM]

    F --> N[Firestore Audit History]
    M --> O[Cloud Logging]

    J --> N
```

### Architecture Components

**1. Voice Interface**

- React-based frontend.
- Google authentication through Firebase.
- Microphone-based natural language interaction.
- Supports English, Hindi, and Hinglish.

**2. AI Reasoning Layer**

- Gemini Live native audio capabilities.
- Google Agent Development Kit (ADK).
- Bidirectional audio streaming.
- Structured tool calling and parameter extraction.
- Handles interruptions and conversational context.

**3. SentinelMesh Control Plane**

- Python-based deterministic policy engine.
- Independently validates every tool invocation.
- Separates trusted user transcripts from untrusted model-generated reasoning.
- Evaluates permissions, identities, roles, duration, and approval requirements.

**4. Cloud Execution Layer**

- Google Cloud IAM integration.
- IAM Conditions for temporary permissions.
- IAM Credentials API for short-lived credentials.
- Dedicated executor account with restricted permissions.
- Cloud Asset Inventory for cloud resource context.

**5. Audit and Approval Layer**

- Firestore for approval workflows and decision history.
- Cloud Logging for operational visibility.
- Rule IDs, risk scores, and human-readable decision explanations.

---

## 🔐 Security Architecture

Security is the foundation of SentinelMesh, not an additional feature.

The AI model is treated as an untrusted component. It can interpret requests and propose actions, but it cannot authorize them.

### 1. Trusted Human Intent

Every request carries two separate text inputs:

- **Trusted transcript:** The actual words spoken by the user.
- **Untrusted model reasoning:** The reason and arguments generated by Gemini.

The policy engine validates the trusted transcript to establish whether the user actually requested a permission grant.

Supported input formats include English, Romanized Hinglish, and Devanagari.

### 2. Recipient Validation

The requested recipient must be explicitly identified in the speaker's own words.

If Gemini introduces a different employee into the tool call, the policy engine rejects the request.

**Security rule:** A valid employee identity does not automatically mean an authorized recipient.

### 3. Restricted IAM Role Catalogue

SentinelMesh maintains a predefined catalogue of permitted IAM roles.

High-privilege roles are explicitly prohibited, including:

- Owner
- Editor
- IAM Administrator
- Service Account roles

Unknown or unsupported roles are rejected.

### 4. Automatic Permission Expiration

Every temporary grant must have a duration between 1 and 24 hours.

Permissions are implemented using Google Cloud IAM Conditions:

```text
request.time < timestamp('EXPIRATION_TIMESTAMP')
```

This ensures that granted access automatically expires without requiring manual revocation.

### 5. Independent Approval Workflow

Approval cannot be granted through voice commands.

A spoken confirmation such as "Yes, approve it" does not authorize a pending request.

Instead:

- Approval takes place through a separate authenticated workflow.
- The approver must have a valid Firebase identity.
- Users cannot approve their own requests.
- Users cannot approve access intended for themselves.

### 6. Least-Privilege Execution

The voice agent's service account has no access to the target cloud project.

Only after the policy engine returns ALLOW does the control plane mint a short-lived, five-minute credential for a dedicated executor account.

The executor itself operates under restricted IAM permissions and can only modify grants involving approved catalogue roles.

This creates multiple independent security boundaries between AI interpretation and cloud execution.

### 7. Fail-Closed Architecture

Unknown actions, policy failures, timeouts, and unavailable control-plane services result in DENY.

If the policy engine cannot establish that an operation is safe, the operation does not proceed.

**Security principle: Failure must never become implicit authorization.**

---

## 🛠️ Technology Stack

| Component             | Technology                             |
| --------------------- | -------------------------------------- |
| AI Model              | Google Gemini Live (`gemini-3.8-live`) |
| Agent Framework       | Google ADK                             |
| Frontend              | React                                  |
| Backend               | Python                                 |
| Authentication        | Firebase Authentication                |
| Database              | Google Cloud Firestore                 |
| Deployment            | Google Cloud Run                       |
| Access Management     | Google Cloud IAM                       |
| Temporary Credentials | IAM Credentials API                    |
| Resource Discovery    | Cloud Asset Inventory                  |
| Logging               | Google Cloud Logging                   |
| Authorization         | Custom deterministic policy engine     |
| Permission Expiration | Google Cloud IAM Conditions            |

---

## ⚙️ Key Features

| Feature                     | Description                                                         |
| --------------------------- | ------------------------------------------------------------------- |
| Voice-driven access         | Request permissions through natural conversation.                   |
| Multilingual interaction    | English, Hindi, and Hinglish support.                               |
| AI-powered interpretation   | Gemini Live converts speech into structured tool calls.             |
| Deterministic authorization | Python policies independently evaluate every request.               |
| Temporary access            | IAM grants expire automatically.                                    |
| Independent approvals       | Separate authenticated approval workflow.                           |
| Least privilege             | Restricted executor identity and role catalogue.                    |
| Auditability                | Decisions include rule IDs, risk scores, and explanations.          |
| Fail-closed execution       | Unavailable or uncertain policy decisions cannot authorize changes. |

---

## 🧪 Engineering Challenges & Lessons Learned

Building SentinelMesh exposed several interesting challenges at the intersection of AI, multilingual speech, and cloud security.

**1. IAM Conditions and Basic Roles**

Initial testing revealed that Google Cloud IAM Conditions cannot be attached to basic roles such as `roles/viewer`.

The solution was to move to supported predefined roles, including `roles/browser` and `roles/bigquery.dataViewer`, and remove basic roles from the permission catalogue.

**2. AI Should Not Make Security Decisions**

Gemini initially refused certain high-privilege requests without invoking the policy engine.

Although this appeared secure, it meant the AI was effectively making the authorization decision.

The agent instructions were redesigned so that requests reach the deterministic policy engine, which explicitly rejects prohibited operations and records the corresponding rule ID.

**3. Unicode and Hindi Tokenization**

Devanagari uses Unicode combining marks. The initial tokenizer incorrectly separated vowel signs from their associated characters.

The tokenizer was updated to preserve combining marks within words, allowing Hindi permission requests to be evaluated correctly.

**4. Speech Recognition and Recipient Verification**

Speech recognition occasionally misinterpreted employee names.

Instead of silently accepting the extracted recipient, SentinelMesh compared it with the actual speaker transcript and rejected mismatches.

**5. Frontend Reliability**

A React styling issue caused rendering failures because CSS style strings were passed in an unsupported format.

Headless browser rendering was introduced to catch frontend issues before deployment.

---

## 📊 Testing and Validation

The prototype was developed and deployed over five days.

Testing focused on:

- Policy enforcement and authorization boundaries.
- Recipient identity validation.
- Prohibited IAM role detection.
- Temporary permission expiration.
- Independent approval workflows.
- Multilingual input processing.
- Speech recognition errors.
- Fail-closed behavior.
- Frontend rendering and integration.

The system also demonstrated that a speech recognition error could be contained by independent policy validation rather than resulting in an unauthorized permission grant.

---

## 🔮 Roadmap

Planned improvements include:

- [ ] Register the ADK agent with Gemini Enterprise through Agent Runtime.
- [ ] Support access requests through enterprise chat interfaces.
- [ ] Introduce voice-based access reviews.
- [ ] Enable queries such as "Who still has edit access to production?"
- [ ] Extend the policy enforcement model to additional cloud providers.
- [ ] Expand resource-level authorization and audit capabilities.

---

## 🧠 Design Philosophy

SentinelMesh is built around one fundamental idea:

**An AI agent should never become the security authority of the system it operates.**

Language models are excellent at interpreting human intent, handling natural conversations, and translating requests into structured actions.

However, authorization requires deterministic, independently testable rules.

By separating reasoning from authority, SentinelMesh demonstrates how AI agents can interact with sensitive enterprise infrastructure without receiving unrestricted control over it.

---

## 👩‍💻 Author

**Nikita Rani**

Built independently as **Team VISN** for the **Build with Google Gemini Hackathon**, organized by Google Cloud, YourStory, and Hack2skill.

- Medium: [https://medium.com/@nikitarani0110/](https://medium.com/@nikitarani0110/)
- GitHub: [https://github.com/nikitarani0](https://github.com/nikitarani0)
- Project: [https://github.com/nikitarani0/sentinelmesh](https://github.com/nikitarani0/sentinelmesh)

---

## 📄 License

License information will be added separately.

---


&#x20; SentinelMesh Voice
&#x20; AI Reasons. Security Policy Decides.
