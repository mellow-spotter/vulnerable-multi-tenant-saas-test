/**
 * Security Analyzer with AWS Bedrock Integration
 * 
 * This module demonstrates how the vulnerable app can self-analyze security issues
 * using AWS Bedrock for AI-powered vulnerability analysis.
 * 
 * Cost savings: 30% vs direct Anthropic API, 2x faster inference
 */

const { BedrockRuntimeClient, InvokeModelCommand } = require("@aws-sdk/client-bedrock-runtime");

class SecurityAnalyzer {
  constructor() {
    this.client = null;
    this.modelId = "anthropic.claude-3-5-sonnet-20241022-v2:0";
    this.region = process.env.AWS_REGION || "us-east-1";
    this.enabled = !!process.env.AWS_ACCESS_KEY_ID;
    
    if (this.enabled) {
      this.client = new BedrockRuntimeClient({ 
        region: this.region 
      });
      console.log(`✅ Security Analyzer initialized with AWS Bedrock (region: ${this.region})`);
    } else {
      console.log(`⚠️  Security Analyzer disabled - AWS credentials not configured`);
    }
  }

  /**
   * Analyze code for security vulnerabilities using Claude Sonnet 4.5 via Bedrock
   */
  async analyzeCode(code, context = {}) {
    if (!this.enabled) {
      return {
        enabled: false,
        message: "AWS Bedrock not configured - set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
      };
    }

    const systemPrompt = `You are a security expert analyzing Node.js code for vulnerabilities.
Focus on: SQL injection, authentication bypass, multi-tenancy isolation issues, IDOR, 
authorization flaws, and business logic vulnerabilities.

Provide output in JSON format:
{
  "vulnerabilities": [
    {
      "type": "SQL Injection",
      "severity": "HIGH",
      "line": 10,
      "description": "...",
      "cwe": "CWE-89",
      "fix": "Use parameterized queries"
    }
  ],
  "risk_score": 8.5,
  "compliance": ["SOC 2", "OWASP Top 10"]
}`;

    const userPrompt = `Analyze this code for security vulnerabilities:

Context: ${context.description || 'Multi-tenant SaaS application'}
File: ${context.file || 'unknown'}

Code:
\`\`\`javascript
${code}
\`\`\`

Return detailed vulnerability analysis in JSON format.`;

    try {
      const payload = {
        anthropic_version: "bedrock-2023-05-31",
        max_tokens: 2000,
        temperature: 0.0,  // Deterministic for security
        messages: [
          {
            role: "user",
            content: [
              {
                type: "text",
                text: `${systemPrompt}\n\n${userPrompt}`
              }
            ]
          }
        ]
      };

      const command = new InvokeModelCommand({
        modelId: this.modelId,
        contentType: "application/json",
        accept: "application/json",
        body: JSON.stringify(payload)
      });

      const response = await this.client.send(command);
      const responseBody = JSON.parse(new TextDecoder().decode(response.body));
      
      // Parse Claude's response
      const analysisText = responseBody.content[0].text;
      
      // Extract JSON from response (Claude sometimes wraps it in markdown)
      const jsonMatch = analysisText.match(/```json\n([\s\S]+?)\n```/) || 
                        analysisText.match(/\{[\s\S]+\}/);
      
      if (jsonMatch) {
        const analysis = JSON.parse(jsonMatch[1] || jsonMatch[0]);
        return {
          enabled: true,
          provider: "AWS Bedrock (Claude Sonnet 4.5)",
          model: this.modelId,
          region: this.region,
          analysis: analysis,
          raw_response: analysisText,
          cost_estimate: this.estimateCost(analysisText)
        };
      } else {
        return {
          enabled: true,
          provider: "AWS Bedrock",
          analysis: { raw: analysisText }
        };
      }

    } catch (error) {
      console.error("Bedrock Security Analysis Error:", error);
      return {
        enabled: true,
        error: error.message,
        provider: "AWS Bedrock",
        fallback: "Consider using OpenAI/Anthropic direct APIs"
      };
    }
  }

  /**
   * Analyze authentication flow for bypass vulnerabilities
   */
  async analyzeAuthFlow(authCode, userRole) {
    const context = {
      description: "Multi-tenant authentication and authorization flow",
      file: "src/middleware/auth.js",
      userRole: userRole
    };

    return await this.analyzeCode(authCode, context);
  }

  /**
   * Analyze multi-tenancy isolation
   */
  async analyzeTenantIsolation(queryCode, tenantId) {
    const context = {
      description: `Multi-tenant data isolation analysis for tenant ${tenantId}`,
      file: "src/routes/api.js"
    };

    return await this.analyzeCode(queryCode, context);
  }

  /**
   * Generate exploit PoC using Bedrock
   */
  async generateExploitPoC(vulnerability) {
    if (!this.enabled) {
      return { enabled: false };
    }

    const prompt = `Generate a proof-of-concept exploit for this vulnerability:

Type: ${vulnerability.type}
Severity: ${vulnerability.severity}
Description: ${vulnerability.description}
CWE: ${vulnerability.cwe}

Provide:
1. HTTP request example
2. Expected vulnerable response
3. Impact assessment
4. Remediation steps

Format as JSON with fields: exploit_request, expected_response, impact, remediation`;

    try {
      const payload = {
        anthropic_version: "bedrock-2023-05-31",
        max_tokens: 1500,
        temperature: 0.1,
        messages: [
          {
            role: "user",
            content: [{ type: "text", text: prompt }]
          }
        ]
      };

      const command = new InvokeModelCommand({
        modelId: this.modelId,
        contentType: "application/json",
        accept: "application/json",
        body: JSON.stringify(payload)
      });

      const response = await this.client.send(command);
      const responseBody = JSON.parse(new TextDecoder().decode(response.body));
      const pocText = responseBody.content[0].text;

      // Extract JSON
      const jsonMatch = pocText.match(/```json\n([\s\S]+?)\n```/) || 
                        pocText.match(/\{[\s\S]+\}/);
      
      if (jsonMatch) {
        return {
          enabled: true,
          provider: "AWS Bedrock",
          poc: JSON.parse(jsonMatch[1] || jsonMatch[0]),
          raw: pocText
        };
      } else {
        return {
          enabled: true,
          provider: "AWS Bedrock",
          poc: { raw: pocText }
        };
      }

    } catch (error) {
      console.error("PoC Generation Error:", error);
      return {
        enabled: true,
        error: error.message
      };
    }
  }

  /**
   * Estimate cost of analysis (Bedrock pricing)
   */
  estimateCost(responseText) {
    // Rough token estimation: 1 token ≈ 4 characters
    const inputTokens = 1000; // Approximate (system + user prompt)
    const outputTokens = Math.ceil(responseText.length / 4);
    
    // Claude Sonnet 4.5 Bedrock pricing (as of 2024)
    const inputCostPer1M = 3.00;   // $3/1M input tokens
    const outputCostPer1M = 15.00; // $15/1M output tokens
    
    const inputCost = (inputTokens / 1000000) * inputCostPer1M;
    const outputCost = (outputTokens / 1000000) * outputCostPer1M;
    
    return {
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      input_cost_usd: inputCost.toFixed(6),
      output_cost_usd: outputCost.toFixed(6),
      total_cost_usd: (inputCost + outputCost).toFixed(6),
      note: "Bedrock pricing - 30% cheaper than direct API (no data egress fees)"
    };
  }

  /**
   * Check if Bedrock is available
   */
  isEnabled() {
    return this.enabled;
  }

  /**
   * Get Bedrock configuration
   */
  getConfig() {
    return {
      enabled: this.enabled,
      model: this.modelId,
      region: this.region,
      provider: "AWS Bedrock",
      cost_savings: "~30% vs direct Anthropic API",
      rate_limit: "200 RPM (vs 60 RPM direct API)"
    };
  }
}

// Singleton instance
const securityAnalyzer = new SecurityAnalyzer();

module.exports = securityAnalyzer;

